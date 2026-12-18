# vpnte-tunnel — API map

Connection runtime and lifecycle: the runtime actor that starts / supervises / switches / stops
the engines (`runtime`, `switch`), the lane that decides who may change the tunnel (`lifecycle`),
the pure state machine (`fsm`), session outcomes and the connection history (`outcome`,
`history`), and the shared vocabulary of all of them (`api`). Depends on `vpnte-base`, `-core`,
`-winnet`, `-profiles`, `-engine`.

```rust
pub const LOCALES: &[(&str, &str)];   // (ru, en) per fragment, file-name order: noadmin-tunnel, fsm, history, lifecycle, runtime
```
The app registers it with `vpnte_base::i18n::init` after the UI's base layer. Every user-facing
text is a `Msg` (render with `vpnte_base`'s lookup or `outcome::render`); English strings in this
crate (`SwitchFailure::message`, `ProtectedRestart::reason`, `reason` arguments) are log text.

Typical app wiring: **`Lifecycle` over `TunnelHandle`**. UI actions, automation and recovery call
the `Lifecycle` only; nobody else calls the `Runtime` (a second caller would bypass admission,
history and notices).

## `api` — shared types, `trait Runtime`
```rust
pub struct VpnProfile { pub id: String, pub profile: Arc<Profile>, pub device: Option<ClientDevice>,
    pub engine: EnginePref /* the server's own choice; Auto = StartRequest::engine */ }
pub use vpnte_engine::xray_config::SelectReason;
pub const MAX_HINT_NAMES: usize = 16; pub const MAX_HINT_ADDRS: usize = 8;   // wire bounds of the hints
pub struct NameHint { pub name: String, pub addrs: Vec<IpAddr> }   // speed3 H2; serde camelCase, refuses unknown
pub struct ServerFacts { pub fresh: bool, pub hints: Vec<NameHint> } // one start or switch only (never the last start)
// fresh (S3-07): a full check of the server (or its settled session) within 10 min, first answer <= 1 s
pub struct EngineRun { pub kind: Engine, pub reason: Option<SelectReason> /* None: local upstream proxy */ }
                                                                     // Copy, Serialize camelCase
pub enum Mode { LocalProxy { addr: String, kind: ProxyKind }, DirectVpn { profile: VpnProfile } }
impl Mode { pub fn kind(&self) -> ModeKind }
pub enum ModeKind { LocalProxy, DirectVpn }                         // "localProxy" / "directVpn"
pub enum Origin { User, Schedule, Rotation, Adaptive, Recovery }     // all but Recovery reset the crash budget
pub enum CaptureKind { Tun, Proxy }                                  // "tun" / "proxy"; settings routing_mode Hard / Soft
pub struct StartRequest { pub mode: Mode, pub capture: CaptureKind, pub kill_switch: KillSwitchLevel,
    pub public_wifi: bool, pub stealth: bool, pub adaptive: AdaptiveMode, pub engine: EnginePref,
    pub origin: Origin }                                             // capture: a strategy the host lacks -> Permission
pub struct StartReceipt { pub generation: u64, pub pid: u32, pub started_at: UnixMs, pub engine: EngineRun,
    pub warnings: Vec<Msg> }                                         // warnings include Xray's dropped settings;
    // a TUN whose readiness probe got no answer within 3 s: `tunnel.runtime.tunSlow` (review
    // tunready-b2: «Первые страницы могут открываться медленнее обычного.»; the start goes on)
pub struct StopOptions { pub preserve_protection: bool, pub preserve_last: bool }   // Default = full stop
pub struct StopReceipt { pub operation_id: String /* stop_<32 hex> */, pub ok: bool, pub runtime_stopped: bool,
    pub forced: bool /* sing-box was killed: no own exit within GRACEFUL_STOP after CTRL_BREAK */,
    pub protection_released: Option<bool>, pub baseline_restored: Option<bool>,
    pub adapter_gone: bool, pub warnings: Vec<Msg> }
impl StopReceipt { pub fn confirms_cleanup(&self) -> bool }        // ok && stopped && both Some(true)
pub struct RestartOptions { pub release_timeout: Duration /* 5 s */, pub cancel: CancellationToken } // Default
pub struct ExitInfo { pub at: UnixMs, pub code: Option<i32>, pub stderr_tail: String /* redacted */,
    pub user_initiated: bool, pub graceful: bool /* ended by itself after our CTRL_BREAK */ }
pub struct NativeSession { pub start: std::num::NonZeroU64, pub switch: u64 }
pub struct TunStatus { pub running: bool, pub native_session: Option<NativeSession> /* local only */,
    pub mode: Option<ModeKind>, pub proxy_addr: Option<String>,
    pub proxy_type: Option<ProxyKind>, pub profile_name: Option<String>, pub protocol: Option<String>,
    pub pid: Option<u32>, pub warning: Option<Msg>, pub proxy_reachable: bool /* Default true */,
    pub started_at: Option<UnixMs>, pub restart_attempt: u8,
    pub capture: Option<CaptureKind> /* Some while a session runs; omitted from JSON when None */,
    pub engine: Option<EngineRun> /* Some while a session runs; omitted from JSON when None */,
    pub session: Option<SessionEndpoints> /* #[serde(skip)]: secrets never serialized */,
    pub listed_only: Option<bool> /* p-wire5 live2-a3: the app scope the run was built with */,
    pub proven_exit: Option<IpAddr> /* p-wire5 L10-7: the exit proof's address (start, then each
        committed switch); None: no address proven (local proxy, proof by traffic) */,
    pub proof_waits_until: Option<UnixMs> /* lab L13-2: a start's slot-A proof waits for the server
        name's handshake slot until then (wall clock); set before the gated echo, cleared when the
        slot comes or the proof ends or is dropped; the service's wire leaves it out (no gate) */,
    pub steps: Option<OpSteps> /* p-connect-live: the last operation's steps, kept through every
        status after it until the next operation begins; None: none ran, or a helper service that
        sends no steps */ }
// p-connect-live: what a connect / switch / crash recovery really does, as it happens. Serde
// camelCase, tolerant (no deny_unknown_fields, `#[serde(other)] Other` on every enum, states and
// outcomes included since p-fix-connectlive): a newer service never breaks this app's decoding.
pub struct OpSteps { pub kind: OpKind, pub seq: u64 /* new number = new operation */,
    pub started_at: UnixMs, pub steps: Vec<Step>, pub end: Option<OpEnd> /* None while it runs */ }
impl OpSteps { pub fn current(&self) -> Option<&Step> }               // the running / waiting one
pub enum OpKind { Connect, Switch, Recovery, Other }
pub struct OpEnd { pub outcome: OpOutcome, pub ms: u64, pub reason: Option<Msg> /* a failure no
    step owns (a refusal before the first step); on an Ok op what it left (a switch's old slot) */ }
pub enum OpOutcome { Ok, Failed, Cancelled, Other /* newer service: no verdict shown */ }
pub struct Step { pub kind: StepKind, pub state: StepState, pub started_at: UnixMs /* wall: the
    app ticks it */, pub ms: Option<u64> /* monotonic, once ended */, pub until: Option<UnixMs>
    /* waiting */, pub note: Option<StepNote>, pub reason: Option<Msg> /* failed */ }
pub enum StepKind { Address, Xray, HandshakeSlot, Routing, SingBox, Tun, Inbound, Proof, Candidate,
    HandOver, Restore, Backoff, TunGone, SystemProxy /* the app's own step */, Other }
pub enum StepState { Running, Waiting, Done, Failed, Stopped, Other /* newer service: as Stopped */ }
impl StepState { pub fn is_open(self) -> bool }
pub enum StepNote { Ahead, LookedUp, EngineLookup /* lookup found nothing: sing-box looks it up */,
    SlotA, SlotB, Echo, Traffic, Other }
pub struct SessionEndpoints { pub clash_port: u16, pub clash_secret: String, pub direct: ProxyEndpoint,
    pub probe: Option<ProxyEndpoint>, pub tun_luid: Option<u64>, pub tun_alias: Option<String>,
    pub proxy_port: Option<u16> /* mixed inbound of a proxy capture */, pub logs: Vec<PathBuf> }
                                                                     // Debug hides secrets; no serde
pub struct ProxyEndpoint { pub port: u16, pub user: String, pub pass: String }
pub enum TunStatusKind { Stopping, Adapting, Stopped, Running, KillSwitchActive,
    Restarting { attempt: u8, max: u8 }, ProxyDown { reason: Msg }, Error { warning: Msg },
    PostTrialFailover { name: String }, CompetingTun { name: String }, CompetingTunCleared }
                                                                     // Display = old wire string ("restarting:1/3");
                                                                     // PostTrialFailover: once, after the sibling started
                                                                     // (status only: the lifecycle's notice comes from FailedOver)
pub enum TunWarning { ForeignTunUnverified, ReleaseUnverified, Other(Msg) }  // Other: e.g. engine routing warnings
impl TunWarning { pub fn msg(&self) -> Msg; pub fn from_msg(msg: Msg) -> Self }   // from_msg: typed for the known keys
pub enum TunnelEvent { StartBegan { generation: u64 }, StartFinished { generation: u64, ok: bool },
    StopFinished { generation: u64, preserved: bool, receipt: StopReceipt },
    SwitchBegan { generation: u64 }, SwitchFinished { generation: u64, verified: bool },
    ProtectedRestart { reason: String }, Status(TunStatusKind), Warning(TunWarning),
    RestartScheduled { delay: Duration },                             // right after Status(Restarting): the wait
    FailedOver { generation: u64, profile_id: String, cause: FailoverCause } }
                                                                     // crash failover: right before its run's
                                                                     // StartFinished { ok: true } (the server that runs)
pub enum FailoverCause { ServerFault, RestartsSpent }               // what was seen: an outbound fault on record
                                                                     // (freeze window) / the restart budget spent
pub const TUN_SETUP_KEY_PREFIX: &str = "tunnel.runtime.tunSetup";  // TUN bring-up failures (history: tun-setup-failed)
pub struct TunError { pub error: AppError, pub warnings: Vec<Msg> }  // From<AppError>, Into<AppError>
impl TunError { pub fn new(kind: ErrorKind, msg: Msg) -> Self; pub fn kind(&self) -> ErrorKind;
    pub fn user_msg(&self) -> Msg; pub fn with_warning(self, warning: Msg) -> Self;
    pub fn leaves_ours(&self) -> bool }                              // its message or a warning names_leftover
pub fn names_leftover(msg: &Msg) -> bool;  // tunnel.runtime.cleanup.*, stopIncomplete, previousNotStopped:
                                           // something of ours stayed (unproven exit, unreleased protection)
impl TunStatus {
    pub fn native_tun(&self) -> Option<NativeSession>                // only a running local TUN
    pub fn holds_ours(&self) -> bool                                // the idle status's warning names_leftover
}
pub enum Slot { A, B }  impl Slot { pub fn other(self) -> Slot }
pub enum SwitchOutcome { Success, Cancelled, Failed }
pub enum SwitchPhase { Stage, Probe, Select, Confirm, Commit, Restore, ConfirmPrevious, StopCandidate,
    StopPrevious, Ownership }
pub struct SwitchFailure { pub phase: SwitchPhase, pub message: String }
pub struct SwitchReceipt { pub outcome: SwitchOutcome, pub committed: bool, pub active_slot: Option<Slot>,
    pub previous_preserved: bool, pub candidate_stopped: bool, pub previous_stopped: bool,
    pub ownership_lost: bool, pub failures: Vec<SwitchFailure>,
    pub engine: Option<EngineRun> /* the committed candidate's */, pub warnings: Vec<Msg> }
                                                                     // Default = "failed"
impl SwitchReceipt { pub fn verified(&self) -> bool }
pub type OwnerCheck = Arc<dyn Fn() -> bool + Send + Sync>;
#[async_trait] pub trait Runtime: Send + Sync {
    async fn start(&self, req: StartRequest, cancel: CancellationToken) -> Result<StartReceipt, TunError>;
        // queued behind the operation in flight; then Cancelled if a stop came after it,
        // Conflict while a tunnel is up (alreadyRunning) or an old exit is unproven (previousNotStopped)
    async fn stop(&self, opts: StopOptions) -> StopReceipt;
    async fn restart_protected(&self, reason: String, next: StartRequest, opts: RestartOptions)
        -> Result<StartReceipt, TunError>;
    async fn restart_with_last(&self, reason: String) -> Result<Option<StartReceipt>, TunError>; // None = idle
    async fn restart_adaptive(&self, mode: AdaptiveMode, reason: String, profile: Option<VpnProfile>)
        -> Result<StartReceipt, TunError>;
    async fn switch_upstream(&self, next: StartRequest, cancel: CancellationToken, is_owner: OwnerCheck)
        -> Option<SwitchReceipt>;                                    // None = not in place: restart_protected
    async fn retry_now(&self) -> bool { false }                       // ks-a: the paused session retries now
    async fn set_kill_switch(&self, level: KillSwitchLevel) {}         // fix-ks: the live session's guard
    fn status(&self) -> watch::Receiver<TunStatus>;
    fn subscribe(&self) -> broadcast::Receiver<TunnelEvent>;         // on Lagged: resync from status()
    fn last_exit(&self) -> Option<ExitInfo>;
    fn recent_fault(&self) -> Option<OutboundFault>;
}
```
Event contract (relied on by the lifecycle, checked by `lifecycle/tests/joint.rs`): the status
watch is updated before the matching `Status` event; every event of an operation is sent before
the call returns; native generations strictly increase per start (lane or crash restart), one
`StartFinished` per `StartBegan`, `StopFinished.generation` = the run it ended; the runtime sends
no notices. `NativeSession::started(generation)` returns no stamp at zero. A running status
tracks the start generation and, initially zero, the last committed in-place upstream switch
number. Failed switches and ordinary health updates do not replace the stamp. The service uses
this key for self-tests whose completion may outlive a run; a timestamp is not an identity.
Engine choice (owner decision 2026-11-11, no silent engine): decided once per start, before any
effect, by `select_engine(profile, server_pref(req.engine, profile.engine))`; a refusal is the
start's `Validation` error with the engine's own message (forced Xray never starts sing-box). The
`EngineRun` (engine + reason) is in `StartReceipt`, `TunStatus::engine`, a committed
`SwitchReceipt` and `SessionView`; history keeps the engine (`Evidence::proxy_engine`). When Xray
runs (start and in-place switch), the app's default TLS tricks are resolved into a clone of the
profile first (`tls.tricks = Some(profile.tls_tricks_for(stealth || adaptive == TlsCompatibility))`,
item 18: the sing-box emitter applies the same rule), and `xray_config::warnings` of that clone
join the start's and the switch's warnings (`Done::warnings`).

## `fsm` — pure connection state machine (no I/O)
```rust
pub enum TunnelState { Disconnected, Connected, Error, Blocked, Unknown }
pub enum Transition { Connecting, Disconnecting, Reconnecting }
pub enum Health { Ok, Degraded }   pub enum TunnelMode { Tun, Soft }   pub enum ProcessState { Running, Stopped }
pub enum ProxyStatus { Running, ProxyDown, Stopped }   pub enum FaultState { Error, Blocked, Unknown }
pub struct TunnelSnapshot { pub version: u8, pub revision: u64, pub state: TunnelState,
    pub transition: Option<Transition>, pub health: Option<Health>, pub mode: Option<TunnelMode>,
    pub process_state: ProcessState, pub proxy_status: ProxyStatus, pub pid: Option<u32>,
    pub started_at: Option<UnixMs>, pub competing_tun: Option<String>, pub cleanup_required: bool,
    pub operation: Option<OpMeta> }                                  // serde camelCase (old wire shape)
pub struct Evidence { pub running: bool, pub pid: Option<u32>, pub soft_applied: bool, pub started_at: Option<UnixMs>,
    pub proxy_capture: bool,                                        // the running engine serves Soft (TunStatus::capture)
    pub held: bool }                                                // TunStatus::holds_ours, or a failure naming a leftover
impl Evidence { pub fn from_status(status: &TunStatus, soft_applied: bool) -> Self }
pub struct Invalid;                                                  // Into<AppError> = Conflict
impl Fsm { new, snapshot, can_start, can_rotate,
    can_confirm_start(Option<Evidence>), can_confirm_stop(Option<Evidence>),
    op_changed(&OpMeta, ..), fault(FaultState, ..), keep_previous(OpId, ..), runtime(&TunStatusKind, ..),
    native_start_began(u64), native_start_finished(u64, bool, ..), native_failover(u64, ..),
    upstream_began(u64, ..), upstream_finished(u64, bool, ..),
    native_stop_finished(u64, bool, &StopReceipt, ..), paused(..) /* ks-a: Blocked + reconnecting */ }
                                       // `..` = the current Option<Evidence>; mutators return Result<(), Invalid>
                                       // except `fault` (always accepted); native_failover: outside an operation
                                       // the failover's run (current generation) may confirm on its own evidence,
                                       // even from Error / Unknown after failed restarts
```
Proofs: Hard = our engine with a real PID and the TUN capture; Soft (NOADMIN.md §2) = our engine
with the proxy capture AND the applied tweaks (`soft_applied`); the mode follows `proxy_capture`.
A connect while connected is refused in both modes (the old Soft refresh is gone).
A full disconnect requires both a receipt that `confirms_cleanup()` and current evidence:
no running engine or PID, no Soft tweaks applied, nothing of ours still held. Process exit
alone is insufficient; an intentional preserved stop is not a full disconnect.
`adapter_gone` is a separate observation, not an additional receipt requirement.
A failed connect ends `Disconnected` (nothing to clean, «Подключить») only for Network /
Internal / Conflict with clean evidence, nothing `held`, no fault, and a start that did not begin
in `Error` (review speed2-a1/b1); otherwise `Error` with its cleanup («Снять защиту»).
Used inside the lifecycle; others only read `TunnelSnapshot` (`Lifecycle::snapshot()`). A start-up
fault is seeded with `fault(FaultState::Unknown, ..)` on a fresh machine (the lifecycle's `fault`).
`fsm::Evidence` (OS evidence) is unrelated to `outcome::Evidence` (session facts in history).

## `outcome` — why a session ended
```rust
pub const VERBATIM: &str = "tunnel.outcome.verbatim";               // "{{text}}": old / free text as a Msg
pub fn verbatim(text: impl Into<String>) -> Msg;   pub fn verbatim_text(msg: &Msg) -> Option<&str>;
pub fn render(msg: &Msg, lang: Lang) -> String;                     // verbatim text even without catalogs
pub enum OutcomeKind { UserStop, AppQuit, ServerSwitch, Rotation, Schedule, ProxyUnreachable,
    ServerRejectedKey, ServerDown, SingboxCrash, Killswitch, TunSetupFailed, NetworkLost, SystemSleep,
    StartFailed, Unknown }                                           // kebab-case wire names
impl OutcomeKind { pub const ALL: [Self; 15]; pub fn as_str(self) -> &'static str;
    pub fn bucket(self) -> DisconnectReason; pub fn confidence(self) -> Confidence;
    pub fn never_connected(self) -> bool }                          // StartFailed | TunSetupFailed
pub enum DisconnectReason { User, Error, Rotation, Schedule, Crash }   // old coarse buckets
pub enum Confidence { Observed, Inferred, Indeterminate }
impl DisconnectReason { pub fn as_str(self) -> &'static str }   impl Confidence { pub fn as_str(self) -> &'static str }
pub enum AdaptiveContext { Baseline, TlsCompatibility, MtuCompatibility, ExternalManaged }  // From<AdaptiveMode>
pub enum NetworkTransition { AdapterRemoved, AdapterAdded, AddressChanged, Text(String) }
impl NetworkTransition { pub fn as_str(&self) -> &str; pub fn parse(text: &str) -> Self }
pub struct Evidence { pub singbox_exit_code: Option<i64>, pub singbox_stderr_tail: Option<String>,
    pub outbound_fault: Option<OutboundFault>, pub adaptive_mode: Option<AdaptiveContext>,
    pub adaptive_attempts: Option<u32>, pub auto_restart_attempts: Option<u32>,
    pub kill_switch_engaged: Option<bool>, pub leak_detected_during_session: Option<bool>,
    pub network_transition: Option<NetworkTransition>, pub egress_country: Option<String>,
    pub egress_ip: Option<String>, pub proxy_engine: Option<Engine>,
    pub proxy_engine_reason: Option<Msg> /* EngineRun::reason as its message; None for a local proxy */,
    pub hint: Option<Msg> }
impl Evidence { pub fn is_empty(&self) -> bool; pub fn normalized(self) -> Self }
pub struct SessionOutcome { pub kind: OutcomeKind, pub headline: Msg, pub evidence: Evidence }
impl SessionOutcome { pub fn new(kind, evidence) -> Self; pub fn with_headline(kind, evidence, headline: Msg) -> Self;
    pub fn start_failure(tun_setup: bool, hint: Option<Msg>, evidence: Evidence) -> Self }
pub fn headline(kind: OutcomeKind, evidence: &Evidence) -> Msg;
pub struct EngineExit { pub since: Duration, pub user_initiated: bool, pub code: Option<i64>,
    pub stderr_tail: Option<String> }
pub struct EndSignals { pub since_resume: Option<Duration>, pub since_network_change: Option<Duration>,
    pub outbound_fault: Option<OutboundFault>, pub kill_switch_active: bool, pub proxy_unreachable: bool,
    pub warning: Option<Msg>, pub restart_attempts: u32, pub engine_exit: Option<EngineExit> }
pub fn classify_end(s: &EndSignals) -> OutcomeKind;  // sleep < 25 s, key rejected, server down,
                                                     // network < 15 s, kill switch, proxy, crash < 30 s, unknown
pub fn unexpected_end(signals: &EndSignals, session: Evidence) -> SessionOutcome;
pub fn node_switch_kind(reason: &str) -> Option<OutcomeKind>;      // "profile rotation to …" / "server switch"
```

## `history` — connection history (`history/connections.json`, ring of 1000, oldest first)
```rust
pub const MAX_ENTRIES: usize = 1000;
pub enum SessionMode { Hard, Soft, Direct }     pub enum Route { Tun, SoftEnv, Unconfirmed }
impl SessionMode { pub fn as_str(self) -> &'static str }   impl Route { pub fn as_str(self) -> &'static str }
pub struct Provenance { pub source: Source, pub owner: Option<Owner> /* "unknown" */, pub route: Route,
    pub confidence: Confidence }
pub struct Entry { pub id: String, pub correlation_id: Option<CorrelationId>, pub provenance: Option<Provenance>,
    pub started_at: UnixMs, pub ended_at: Option<UnixMs>, pub duration_ms: Option<u64>,
    pub profile_name: String, pub profile_id: String, pub mode: SessionMode, pub bytes_down: u64,
    pub bytes_up: u64, pub disconnect_reason: DisconnectReason, pub error_message: Option<Msg>,
    pub outcome: Option<SessionOutcome> }                           // camelCase, Electron field names
impl Entry { pub fn connection_ms(&self) -> u64; pub fn is_valid(&self) -> bool;
    pub fn from_new(new: NewEntry) -> AppResult<Entry> }
pub struct NewEntry { pub correlation_id: Option<CorrelationId>, pub source: Source, pub owner: Option<Owner>,
    pub route: Route, pub started_at: UnixMs, pub ended_at: UnixMs, pub duration_ms: u64,
    pub profile_name: String, pub profile_id: String, pub mode: SessionMode, pub bytes_down: u64,
    pub bytes_up: u64, pub outcome: SessionOutcome }
pub struct ConnectionHistory { pub entries: VecDeque<Entry> }      // core::store::Document, lenient per row
impl ConnectionHistory { pub fn push(&mut self, entry: Entry);
    pub fn from_legacy(legacy: &Value) -> (ConnectionHistory, usize /* dropped */) }
pub struct LegacyImport { pub imported: usize, pub dropped: usize }
impl LegacyImport { pub fn warning(&self) -> Option<Msg> }          // tunnel.history.legacyDropped
pub struct Filter { pub levels: Vec<DisconnectReason>, pub date_from: Option<UnixMs>,
    pub date_to: Option<UnixMs>, pub text: Option<String> }
pub fn filter<'a>(entries: impl IntoIterator<Item = &'a Entry>, f: &Filter, lang: Lang) -> Vec<Entry>;
pub enum Period { Day, Week, Month }  impl Period { pub fn window_ms(self) -> i64 }
pub struct Stats { pub total_time_ms: u64, pub total_bytes_down: u64, pub total_bytes_up: u64, pub entry_count: usize }
pub fn stats<'a>(entries: impl IntoIterator<Item = &'a Entry>, period: Period, now: UnixMs) -> Stats;
pub const CSV_HEADER: &str;                                          // 18 columns
pub fn to_csv<'a>(entries: impl IntoIterator<Item = &'a Entry>, lang: Lang) -> String;   // formula-guarded
pub fn to_json<'a>(entries: impl IntoIterator<Item = &'a Entry>, lang: Lang) -> AppResult<String>;
#[derive(Clone)] pub struct History;                                // Arc<Store<ConnectionHistory>> inside
impl History { pub fn new(store: Arc<Store<ConnectionHistory>>) -> Self; pub fn open(root: &Path) -> Self;
    pub fn store(&self) -> &Arc<Store<ConnectionHistory>>; pub fn subscribe(&self) -> watch::Receiver<u64>;
    pub fn add(&self, new: NewEntry) -> AppResult<Entry>; pub fn list(&self) -> Vec<Entry>;
    pub fn filter(&self, f: &Filter, lang: Lang) -> Vec<Entry>; pub fn stats(&self, period: Period, now: UnixMs) -> Stats;
    pub fn clear(&self) -> AppResult<()>; pub fn export_csv(&self, lang: Lang) -> String;
    pub fn export_json(&self, lang: Lang) -> AppResult<String>;
    pub fn import_legacy(&self, legacy: &Value) -> AppResult<LegacyImport> }
```
Writes are blocking file I/O (`spawn_blocking` in async code). The lifecycle writes every row; the
app reads (`list` / `filter` / `stats` / exports, `subscribe` for changes), clears, and calls
`import_legacy(&decrypted_electron_store)` once during the legacy import.
Row names are data (never localized): the server's name; over a local proxy `Proxy <addr>` in
both modes (ids `local-proxy` / `local-proxy-soft-<kind>`); `Direct VPN` when no server was
known. The row's `mode` carries the mode name («Туннель» / «Прокси»).
Statistics include starts in the closed interval from `now - period.window_ms()` (saturating)
through `now`, excluding `StartFailed` and `TunSetupFailed`. JSON export renders message fields,
including `proxyEngineReason`, in the requested language; the stored messages remain unchanged.

## `lifecycle` — the lane: who may change the tunnel
```rust
pub const DEFAULT_TIMEOUT: Duration;                                 // 120 s per lane operation
pub use crate::api::TUN_SETUP_KEY_PREFIX;
pub enum ConnectTarget { LocalProxy { addr: String, kind: ProxyKind },   // Hard (TUN): service or elevated host
    DirectVpn { profile_id: Option<String> /* None = active server */ },
    Soft { addr: String, kind: ProxyKind },                          // Soft: engine + proxy capture + tweaks
    SoftVpn { profile_id: Option<String> } }
impl ConnectTarget { pub fn is_soft(&self) -> bool }
pub struct ConnectReq { pub target: ConnectTarget, pub owner: Owner, pub source: Source,
    pub correlation: Option<CorrelationId>, pub adaptive: AdaptiveMode, pub timeout: Duration,
    pub cancel: Option<CancellationToken> }
impl ConnectReq { pub fn new(target: ConnectTarget, owner: Owner, source: Source) -> Self }
pub enum StopCause { User, AppQuit, Schedule, Timeout, Cancelled, Preempted, Failed }
pub struct DisconnectReq { pub cause: StopCause, pub owner: Owner, pub source: Source,
    pub correlation: Option<CorrelationId>, pub timeout: Duration,
    pub keep_protection: bool }  // kill switch on: Soft keeps its tweaks on the dead port, TUN its block
                                 // (preserved stop); state blocked + notice keptBlocked / keptSoftBlocked
impl DisconnectReq { pub fn new(cause: StopCause, owner: Owner, source: Source) -> Self }
pub struct SwitchReq { pub profile_id: String, pub owner: Owner, pub source: Source,
    pub correlation: Option<CorrelationId>, pub timeout: Duration, pub cancel: Option<CancellationToken> }
impl SwitchReq { pub fn new(profile_id: impl Into<String>, owner: Owner, source: Source) -> Self }
pub struct Done { pub warnings: Vec<Msg> }
pub enum ConnError { Refused(Msg), NoServer(Msg), Cancelled(Msg), Timeout(Msg), Failed(TunError) }
impl ConnError { pub fn kind(&self) -> ErrorKind /* Refused|NoServer = Conflict */; pub fn user_msg(&self) -> Msg;
    pub fn warnings(&self) -> &[Msg] }                               // From<ConnError> for AppError
pub struct SessionView { pub owner: Owner /* holder */, pub profile_id: String, pub profile_name: String,
    pub mode: SessionMode, pub generation: Option<u64>, pub adaptive: AdaptiveMode, pub started_at: UnixMs,
    pub engine: Option<EngineRun> }              // history evidence: proxy_engine + proxy_engine_reason
impl SessionView { pub fn server_id(&self) -> Option<&str> }      // list id (Hard or Soft); None = local proxy
pub enum SessionEvent { Up(SessionView),
    Ended { session: SessionView, outcome: OutcomeKind, continues: bool } } // continues: the Up of the run
                                 // that replaces it is next (switch that took, failover); false: nothing runs
pub struct ShutdownReport { pub engines_stopped: bool, pub soft_restored: bool, pub capture_stopped: bool,
    pub timed_out: bool }
#[derive(Clone)] pub struct Lifecycle;
impl Lifecycle {
    pub fn spawn(deps: LifecycleDeps) -> Self;                       // inside a tokio runtime
    pub async fn connect(&self, req: ConnectReq) -> Result<Done, ConnError>;     // dropping the future cancels
    pub async fn disconnect(&self, req: DisconnectReq) -> Result<Done, ConnError>;
    pub async fn rotate(&self, req: SwitchReq) -> Result<Done, ConnError>;       // history: rotation
    pub async fn switch_upstream(&self, req: SwitchReq) -> Result<Done, ConnError>; // history: server-switch
    pub async fn restart_with_last(&self, reason: impl Into<String>, owner: Owner, source: Source)
        -> Result<Done, ConnError>;                                  // settings changed; idle = no-op success
    pub async fn restart_adaptive(&self, mode: AdaptiveMode, sibling: Option<String>, owner: Owner)
        -> Result<Done, ConnError>;                                  // idle = Refused(lane.notRunning)
    pub fn cancel_pending(&self);                                    // H-04: a start of owner <= Manual / a reconnect
    // Short local commits only: the lane stays held until a started blocking writer drains.
    pub async fn commit_while_idle<T, F>(&self, apply: F) -> Result<T, ConnError>; // F: FnOnce() -> T, both Send + 'static
    pub async fn maintenance<T, F, Fut>(&self, f: F) -> Result<T, ConnError>; // F: FnOnce() -> Fut, all Send + 'static;
                                                                     // idle lane, not connected (A-05); past the
                                                                     // 120 s budget: Timeout, state unknown
    pub async fn shutdown(&self, budget: Duration) -> ShutdownReport;  // closes admission, stops as app-quit
    pub async fn reopen(&self) -> bool;
    pub fn snapshot(&self) -> watch::Receiver<TunnelSnapshot>;
    pub fn session(&self) -> watch::Receiver<Option<SessionView>>;
    pub fn session_key(&self) -> Option<[u8; 16]>;                   // Profile::identity of the key the live
                                                                     // session dialled (None: idle, local proxy,
                                                                     // adopted run); speed2-a4
    pub fn events(&self) -> broadcast::Receiver<SessionEvent>;
    pub fn busy(&self) -> bool;  pub async fn idle(&self);         // idle: no lane operation in flight (callers bound it)
    pub fn kept_by(&self) -> Option<Owner>;                          // holder of the session a keep_protection stop
                                                                     // ended, while that block lasts (a start that
                                                                     // runs or a full stop clears it): whoever ends
                                                                     // that holder's run releases it (full stop)
    pub fn fault(&self, state: FaultState);                         // start-up recovery / panic hook: no I/O
    pub fn adopt(&self, owner: Owner);                               // a higher owner takes the session over
    pub fn resumed(&self);  pub fn network_changed(&self, transition: NetworkTransition);  pub fn leak_detected(&self);
}
// collaborators the app implements over the other crates
pub struct ServerChoice { pub server: VpnProfile, pub country: Option<String> }
pub trait ProfileSource: Send + Sync { fn resolve(&self, id: Option<&str>) -> Option<ServerChoice>; }
#[async_trait] pub trait SoftProxy: Send + Sync { fn applied(&self) -> Option<bool>;
    async fn apply(&self, addr: &str, kind: ProxyKind) -> AppResult<()>; async fn rollback(&self) -> AppResult<()>;
    async fn is_configured(&self, addr: &str, kind: ProxyKind) -> AppResult<bool>;   // read-back proof of Soft
    async fn taken(&self) -> bool { false } }   // fix-follow: another program's proxy, read as such
    // (ks-b); a same-port restart leaves only that alone, anything else is applied and read back
pub trait Monitor: Send + Sync { fn suppress_leak_tests(&self, span: Duration); fn start(&self, generation: Option<u64>);
    fn stop(&self); fn egress_ip(&self) -> Option<String>; }
#[async_trait] pub trait Forensics: Send + Sync { fn start_session(&self, mode: SessionMode, target: &str);
    fn interrupted(&self); // synchronous detach on unexpected stop; flush may be deferred
    async fn stop_session(&self, reason: &str) -> bool; fn session_bytes(&self) -> (u64, u64); }
#[async_trait] pub trait ExternalProxies: Send + Sync { async fn stop_all(&self, reason: &str); }
pub enum NoticeKind { VpnConnect, VpnDisconnect, ConnectionError, ProfileRotation }
pub trait Notifier: Send + Sync { fn notify(&self, notice: Notice, kind: NoticeKind); }
#[derive(Clone)] pub struct LifecycleDeps { pub runtime: Arc<dyn Runtime>, pub profiles: Arc<dyn ProfileSource>,
    pub soft: Arc<dyn SoftProxy>, pub monitor: Arc<dyn Monitor>, pub forensics: Arc<dyn Forensics>,
    pub proxies: Arc<dyn ExternalProxies>, pub notifier: Arc<dyn Notifier>, pub history: History,
    pub settings: Arc<Store<Settings>>,
    pub always_available: Arc<AtomicBool> /* helper can keep "Always" safe */,
    pub foreign_vpn: Arc<dyn ForeignVpn> }
impl LifecycleDeps { pub fn kill_switch(&self) -> KillSwitchLevel }   // stored level, effective
pub trait ForeignVpn: Send + Sync { fn full_tunnel(&self) -> Option<String>; }  // blocking adapter walk
pub struct SystemForeignVpn;                                         // winnet foreign_tun, severity Conflict
// ks-a: the kill switch of the running session and its paused state
pub struct SessionGuard { pub level: KillSwitchLevel, pub foreign_vpn: Option<String> }
impl SessionGuard { pub fn new(level, soft: bool, foreign_vpn: Option<String>) -> Self; pub fn pauses(&self) -> bool }
pub struct Pause { pub since: UnixMs, pub next_attempt: Option<UnixMs>,
    pub manual: bool /* nothing retries by itself: auto-restart off */, pub key_rejected: bool }
pub struct KillSwitchView { pub pause: Option<Pause>, pub foreign_vpn: Option<String> }  // Default
impl Lifecycle { pub fn kill_switch(&self) -> watch::Receiver<KillSwitchView>;
    pub fn kill_switch_changed(&self);                              // the stored level changed
    pub async fn retry_now(&self) -> bool }                          // «Подключить»: false = nothing paused
```
Kill switch (ks-a, research killswitch §5): a connect decides the session's guard: the level in
force (`LifecycleDeps::kill_switch`; proxy capture never holds "Always": it acts as "If the VPN
drops"), `Off` when another full-tunnel VPN carries the default route (proxy capture only: a
Tunnel connect is refused then; `KillSwitchView::foreign_vpn` names it while the session lives).
The request carries that level. The guard stays current (fix-ks): it is read again when the
app calls `kill_switch_changed` (after a level change), when an outage begins, and every 30 s
while another VPN keeps a proxy session from pausing (the line follows a live scan); a change
goes to the runtime (`Runtime::set_kill_switch`) and, when an outage now pauses, the Soft
tweaks go back on the dead port. A drop of a session whose guard pauses (runtime `Restarting`
or `KillSwitchActive` outside an operation; `KillSwitchActive` always counts as held) keeps the
session open and paused: FSM `paused` (`Blocked` + reconnecting, a later native success confirms
on evidence), `KillSwitchView::pause` with the next attempt (`RestartScheduled`) and
`key_rejected` (outbound fault `RealityKeyMismatch`), `manual` when the runtime holds the block
and schedules nothing (auto-restart off; a stale countdown is cleared), Soft tweaks stay on the
port. A planned
reconnect that fails while the runtime holds (its last status `Restarting` / `KillSwitchActive`)
pauses too, without the recovery stop. The pause ends with a native reconnect (`restored` only
when the user was told), the sibling of a failover, a stop (row `user-stop` etc.) or quit. One
notice per outage after 10 s (`paused`, body `manual` when nothing retries by itself;
`keyRejected` when the key was rejected; `reconnecting` when the guard does not pause, body
`direct` only for a proxy session whose tweaks were rolled back, `other` for that case next to
another VPN, else the neutral `body`), a second one only for a key rejected later.
Admission: a strictly higher `Owner` pre-empts a running start; stops coalesce and win over
everything except a strictly higher start; refusals are `Refused` with a `tunnel.lifecycle.lane.*`
message. Engine / kill switch / stealth / public Wi-Fi come from `settings` at start time; the
start origin from the owner. Not enforced here (the app's automation `Coordinator` does it): a
`disconnect` by an owner lower than `SessionView::owner`; restarting the previous server after a
failed `rotate` (on failure: still connected on the old server -> report "not started", else
wait for `idle()` — the switch answers while its recovery stop still holds the lane — and
`connect` the previous server). A runtime crash failover moves the session to the sibling
(`FailedOver`) whatever the state machine concluded: the crashed server's row ends as
server-switch with the `outcome.failover` (cause `ServerFault`) or `outcome.failoverRestarts`
(`RestartsSpent`) headline (`continues`), the sibling's `Up` follows under the same holder, with
one `failover` notice. When its start finishes while a lane operation owns the session, the move
waits for that operation's end and happens before its own ending (a restart of the last start
then names the sibling); a stop drops it (the stop ended the sibling's run).

Soft (NOADMIN.md §2): a Soft connect starts the runtime with `CaptureKind::Proxy` for either upstream,
then `SoftProxy::apply("127.0.0.1:<SessionEndpoints::proxy_port>", Http)` and `is_configured` must read
it back; only then is it published (FSM: engine + tweaks). A failed apply / read-back is a failed start
with a row; the recovery stop rolls back what was applied and stops the engine. A stored
`strict` runs as "If the VPN drops" in Soft (ks-a; no refusal).
Disconnect / shutdown roll the tweaks back FIRST, then stop the engines. A Hard start rolls leftover
tweaks back first (refused rollback = failed start, L-15); a running engine of an earlier run gets the
full stop. Switch / restarts keep the capture; after a new run the tweaks follow its port (normally
unchanged: kept, read back). Engine lost for good (runtime `Stopped` outside an operation, i.e. the
guard does not pause): the session ends, the tweaks are rolled back at once with one notice
`softRestored`; a held drop is the pause above (tweaks stay on the port). Crash restart
(w3-automation): with a guard that does not pause a wait longer than the plain backoff
(`RestartScheduled { delay }` > 10 s, i.e. a frozen server's quiet window) rolls the tweaks back
at once and the next run re-applies them before the state machine judges it (read-back failed:
rolled back again, not connected, notice `softResumeFailed`); a short backoff or a pausing
guard keeps them on the port.

## `runtime` — the actor and its seams
```rust
#[derive(Clone)] pub struct TunnelHandle;                           // implements api::Runtime
impl TunnelHandle { pub fn spawn(deps: RuntimeDeps) -> Self }        // inside a tokio runtime
#[derive(Clone)] pub struct RuntimeDeps { pub engines: Arc<dyn Engines>,
    pub tun: Option<Arc<dyn Capture>> /* None = not elevated: Tun starts answer Permission */,
    pub proxy: Arc<dyn Capture> /* ProxyCapture */, pub inputs: Arc<dyn InputsSource>,
    pub failover: Option<Arc<dyn Failover>>,
    pub confirmations: Option<Arc<dyn Confirmations>>, pub timings: Timings }
pub struct Timings { pub ready, capture_ready, exit, release: Duration, pub backoff: [Duration; 3] /* 0/5/10 s (S3-01) */,
    pub slow_retry: [Duration; 3] /* 60/120/300 s, then the last: paused kill switch (ks-a) */,
    pub freeze /* 130 s: crashed server with a fault stays quiet */,
    pub retry_spacing /* 20 s: «Подключить» on one server at most this often (fix-ks) */,
    pub stable /* 30 s */, proxy_watch /* 5 s */, proxy_probe, proxy_listen, egress_watch /* 15 s */,
    evidence_age /* 45 s */, capture_watch /* 15 s */, confirm_candidate, confirm_previous: Duration } // Default
    // exit = wait after the kill; an engine stop first waits up to engine GRACEFUL_STOP (3 s)
    // for the engine's own exit after CTRL_BREAK, so one engine stop takes at most 3 s + exit
pub const MAX_RESTARTS: u8 = 3;
pub struct UserInputs { pub smart_ru: bool, pub smart_ru_maps_direct: bool, pub rule_set_dir: Option<PathBuf>,
    pub domain_rules: Vec<DomainRule>, pub split_direct: Vec<String>, pub split_vpn: Vec<String>,
    pub split_inactive: Vec<InactiveSplit>,
    pub only_listed: Option<Vec<String>>, // Some(own exe regexes) = only the split's VPN apps + the app
                                          // (engine plan::Scope::OnlyListed, re-check 16); None = every app
    pub proxy_bypass: Vec<String>,        // Settings::proxy_bypass: direct-out rules under proxy capture
    pub dns: Option<DnsAddr>, pub kill_switch: KillSwitchLevel,
    pub public_wifi: bool, pub stealth: bool, pub auto_restart_on_crash: bool }  // serde camelCase, Default
impl UserInputs { pub fn split(&self) -> ResolvedSplit }
pub struct InactiveSplit { pub name: String, pub path: String, pub missing: bool }
#[async_trait] pub trait InputsSource: Send + Sync { async fn snapshot(&self) -> AppResult<UserInputs>;
    fn server_facts(&self, profile_id: &str) -> ServerFacts { /* default: none */ } }
    // speed3 H2: what the client sent with the request in flight, handed out ONCE for that server
    // (the helper service's SharedInputs); read it once per start / switch and keep the value
#[async_trait] pub trait Failover: Send + Sync {                   // post-trial failover (servers)
    async fn next_live_sibling(&self, cancel: &CancellationToken) -> Option<VpnProfile>;
    fn commit(&self, profile_id: &str);
    fn fresh(&self, profile_id: &str) -> bool { false } }         // S3-07: the app's own evidence (in-process)
pub trait Confirmations: Send + Sync { fn confirmed_within(&self, age: Duration) -> bool; } // monitoring
// how traffic is captured (the only module that knows TUN / WFP / adapters); chosen per start by
// StartRequest::capture; switching strategy first releases what the old one still holds
#[async_trait] pub trait Capture: Send + Sync {
    async fn prepare(&self, req: &StartRequest, avoid: &[String]) -> AppResult<CapturePlan>;
    fn config(&self, plan: &CapturePlan, parts: &EngineParts) -> Result<(Value, [u8; 32]), ConfigError>;
    fn compat(&self, plan: &CapturePlan, parts: &EngineParts) -> Result<[u8; 32], ConfigError>;
        // S3-10: the key alone (TUN / proxy compute it without the render; the default renders)
    async fn begin(&self, plan: &CapturePlan, session_programs: &[PathBuf]) -> AppResult<()>;
    async fn ready(&self, plan: &CapturePlan, timeout: Duration, cancel: &CancellationToken) -> AppResult<CaptureProof>;
    async fn routes_ok(&self, proof: &CaptureProof) -> bool;
    async fn lost(&self) -> AppResult<()>;
    async fn release(&self) -> AppResult<()>;
    async fn wait_gone(&self, plan: &CapturePlan, timeout: Duration, cancel: &CancellationToken) -> bool;
    async fn check(&self, proof: &CaptureProof) -> CaptureCheck;
    fn guard(&self, plan: &CapturePlan) -> KillSwitchLevel { plan.guard }  // TunCapture: level in force, live
    fn ports(&self, plan: &CapturePlan) -> Vec<u16> { Vec::new() } }  // lab live-9 L9-1: the capture's own
    // listeners (ProxyCapture: its mixed port); every other port of the start (slots A/B, the controller,
    // the authenticated inbounds, dns-bootstrap, lab mihomo) is allocated around them, so the config's
    // listeners are distinct by construction. A Connect that failed with `Network`, `Internal` or
    // `Conflict` (the handshake budget's "retry in N s") and left nothing of ours ends `Disconnected`
    // (L9-1, review live2-a1). `bring_up` reads the inputs snapshot beside capture / upstream plan /
    // slot A and awaits it at the config (L9-2, timing line `routing inputs ready`). The exit proof
    // takes its first handshake slot before its clocks run (live2-a1): a budget wait is never NoReply.
pub struct CapturePlan { pub alias: Option<String> /* TUN alias, or the mixed port as text */, pub form: TunForm,
    pub stack: TunStack, pub mtu: u16, pub guard: KillSwitchLevel /* what the protection enforces */,
    pub warnings: Vec<Msg> }
pub struct CaptureProof { pub luid: Option<u64>, pub alias: Option<String>, pub port: Option<u16> }
pub enum CaptureCheck { Clear, Competing(String), Unknown, Lost }  // Lost: the core is ended as a crash
pub struct EngineParts { pub upstream: Upstream, pub listeners: Listeners, pub routing: RoutingParts,
    pub phys_dns: Vec<Ipv4Addr> }
pub struct TunForm { pub dual_stack: bool, pub dns_hijack: bool }
pub fn tun_form(level: KillSwitchLevel, leak_protection: bool) -> TunForm;  // WFP guard -> dual stack + native DNS
pub struct TunCapture;  impl TunCapture { pub fn new(protection: Arc<vpnte_winnet::wfp::Protection>) -> Self }
pub struct ProxyCapture;  impl ProxyCapture { pub fn new() -> Self;   // + Default; needs no privileges
    pub fn port(&self) -> Option<u16> }   // the session's mixed port (the app's local-proxy scan skips it)
// engines (real: RealEngines over vpnte_engine; tests: fakes in runtime/tests)
#[async_trait] pub trait CoreProc: Send + Sync { fn pid(&self) -> u32;
    async fn wait_ready(&self, timeout: Duration, cancel: &CancellationToken) -> Result<(), StartError>;
    async fn terminate(&self, within: Duration) -> Result<ExitInfo, StopError>;  // engine ExitInfo
    fn exit_watch(&self) -> watch::Receiver<Option<ExitInfo>>; fn recent_fault(&self) -> Option<OutboundFault>; }
#[async_trait] pub trait Slots: Send + Sync {                      // engine Slot / SlotEndpoint / XrayError
    async fn start(&mut self, slot: Slot, ep: SlotEndpoint, launch: SlotLaunch, cancel: &CancellationToken)
        -> Result<(), XrayError>;
    async fn restart(&mut self, slot: Slot, cancel: &CancellationToken) -> Result<(), XrayError>;
    async fn stop(&mut self, slot: Slot) -> Result<(), XrayError>; async fn stop_all(&mut self) -> Result<(), XrayError>;
    fn activate(&mut self, slot: Slot) -> Result<(), XrayError>; fn running(&self, slot: Slot) -> bool;
    fn recent_fault(&self, slot: Slot) -> Option<OutboundFault>; }   // Xray's log, last 2 min
#[async_trait] pub trait Engines: Send + Sync {
    fn spawn_core(&self, config: &[u8]) -> io::Result<Arc<dyn CoreProc>>;   // config on stdin
    fn slots(&self, events: mpsc::Sender<XrayEvent>) -> Box<dyn Slots>;
    fn singbox_exe(&self) -> PathBuf; fn xray_exe(&self) -> PathBuf; fn log_files(&self, slots: bool) -> Vec<PathBuf>;
    async fn select(&self, clash: &ClashEndpoint, slot: Slot) -> AppResult<()>;
    async fn upstream_downloads(&self, clash: &ClashEndpoint) -> AppResult<Vec<(String, u64)>>;
    async fn slot_downloads(&self, clash: &ClashEndpoint, slot: Slot) -> AppResult<Vec<(String, u64)>>;
                                // p-speed F4: the connections through one Xray slot only
    fn handshake_wait(&self, server: &Profile) -> Duration; // p-speed F4: the gate's wait now (zero:
                                // free); L13-2: a start's proof publishes it as `proof_waits_until`
    async fn resolve(&self, hosts: &[String], path: ResolvePath, cancel: &CancellationToken)
        -> Result<Resolved, ResolveFault>;
    async fn egress_via(&self, server: &Profile, port: u16, creds: &Creds, settle: Option<Duration>,
        cancel: &CancellationToken)
        -> AppResult<IpAddr>;   // an authenticated loopback SOCKS listener (a staged slot, a native
                                // start's `live-check-in`); each echo request = a new handshake to
                                // `server`; 15 s from the moment the route accepts, a 2nd echo
                                // service joins after 5 s or a failure (p-live2, lab F-3);
                                // `settle` (p-speed, lab live-7 F1): a provider balancer behind the
                                // listener has judged its members by then: one more request then,
                                // budget max(15 s, settle + 8 s). Certificates are checked offline
                                // (`vpnte_base::http::offline`)
    async fn egress(&self, via: Option<u16>, timeout: Duration, cancel: &CancellationToken)
        -> AppResult<IpAddr>;   // through the tunnel: default route (TUN) or `via` = the proxy
                                // capture's mixed port (the app's requests never use the system proxy);
                                // `timeout` x 2 in all, the 2nd service joins after `timeout`
    async fn egress_core(&self, port: u16, creds: Option<&Creds>, limit: Duration,
        settle: Option<Duration>, cancel: &CancellationToken)
        -> AppResult<IpAddr>;   // lab L11-3: through a loopback inbound of the running core (socks5h,
                                // names resolved upstream) to the slot its selector points at; `limit`
                                // as `egress`'s `timeout`; `settle` (from now): an unjudged balancer:
                                // one service, asked again at the settle point, budget max(2 x limit,
                                // settle + 8 s), two requests at most. Default: `egress(Some(port))`
    async fn local_proxy(&self, addr: &HostPort, limit: Duration) -> AppResult<Option<PathBuf>>;
    async fn physical_dns(&self) -> Vec<Ipv4Addr>;
    // speed3 S3-05: one detached lookup through a TUN run's new core (default: none)
    async fn warm_dns(&self, clash: &ClashEndpoint) {} }
// the app's handshake budget (probe discipline): the tunnel cannot depend on vpnte-probes
#[async_trait] pub trait HandshakeGate: Send + Sync {
    async fn admit(&self, server: &Profile, cancel: &CancellationToken) -> AppResult<()>;  // Err: deferred / cancelled
    fn wait_now(&self, server: &Profile) -> Duration; }  // how long `admit` would wait now (zero: at once)
#[derive(Debug, Clone, PartialEq, Eq)] pub struct EngineExes { pub singbox: PathBuf, pub xray: PathBuf }  // canonical paths
pub struct RealEngines;
impl RealEngines { pub fn new(singbox: PathBuf, xray: PathBuf, logs: Option<PathBuf>) -> Self   // fixed executables
    pub fn following(exes: watch::Receiver<EngineExes>, logs: Option<PathBuf>) -> Self  // read at every engine
        // start: an engine the update channel switched runs from the next start on (p-follow)
    pub fn with_gate(self, gate: Arc<dyn HandshakeGate>) -> Self     // every slot echo request waits for a slot
    pub fn starts(&self) -> watch::Receiver<EngineStarts>   // fix-follow: the files this runtime started
    pub fn feed(&self) -> EngineFeed }   // take it before the engines move into RuntimeDeps
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct EngineStarts { pub singbox: Started, pub xray: Started }
#[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct Started { pub count: u64, pub exe: Option<PathBuf> }
    // every sing-box core spawn (attempts too) and Xray slot set, with its file: the update
    // channel's trial counts a start for a version only when that version's file ran
#[derive(Clone)] pub struct EngineFeed;  // the sing-box cores of this runtime, for in-process consumers
impl EngineFeed { pub fn subscribe_lines(&self) -> broadcast::Receiver<Arc<str>>;  // RAW lines of every core
                                         // (crash restarts included; backlog 1024): never log them
    pub fn last_config(&self) -> Option<Arc<[u8]>>; }   // JSON of the last core started (memory only)
```
Behaviour the caller can rely on: one task serialises every operation (a start waits for the one in
flight); `stop()` cancels a start / switch / restart in flight and waits for its compensation;
concurrent stops share one receipt. A stop interrupts pending routing-input and adapter reads
during start, switch admission and recovery; it does not skip rollback of changes already made.
Exit proof (p-live2, lab F-3 / F-4): no Direct VPN start is published before traffic went through
its server. An Xray slot echoes through its own SOCKS before any route points into it (as before);
a native start echoes through the core's `live-check-in` after the capture is up (answers without
an address count as traffic there). An oversized IP echo body (over 4 KiB) is an answer
without an address, not a parsed address or a silent server. While the proof runs, `TunStatus::engine` is set and `running`
is not (the start page's «Проверяем выход…»). A proof that got nothing back fails the start with
`tunnel.runtime.exitSilent` (mode-neutral); a local upstream proxy is proven by its listener only.
Crash policy: auto-restart (origin `Recovery`, `Restarting{n,3}` first, backoff 0 / 5 / 10 s (S3-01: the first restart at once; a TUN waits ≤ 300 ms for the dead adapter, its block armed throughout; Xray slot restarts 0 / 2 / 5 s), budget
reset after 30 s stable), then failover once (when a `Failover` is given), then: kill switch off
-> release + `Stopped`; on (`standard` / `strict` as in force) with auto-restart off -> keep
blocking (`KillSwitchActive`, no retry); on + budget spent -> keep blocking and retry slowly
(ks-a, no silent release): `KillSwitchActive`, then `RestartScheduled { delay }` with
`Timings::slow_retry` 60 / 120 / 300 s, then every 300 s, never shorter than the freeze window;
each failed slow retry announces `KillSwitchActive` + `RestartScheduled` again. A protected
restart / restart with last / adaptive restart whose start fails while the kill switch holds the
protection (`Adapting`, guard != Off) counts as a drop: no full stop, the crash policy above
runs (the call still answers its error). `Runtime::retry_now` (default `false`; `TunnelHandle`:
`true` when a crashed or held session with a last start exists and no operation runs) runs that
recovery start at once, whatever the auto-restart setting — unless the server must stay quiet
(its freeze window, or an attempt less than `Timings::retry_spacing` ago): then the attempt
moves to the earliest allowed moment (`RestartScheduled`) and still runs with auto-restart off
(fix-ks). The crash policy reads the guard live: `Capture::guard(plan)` (default `plan.guard`;
the TUN capture answers the protection's level in force, which the app's guard or the helper
service changes during a session); `Runtime::set_kill_switch` (`TunnelHandle`) sets the running
session's `last` request and plan guard (proxy capture: never "Always"). `restart_with_last` /
`restart_adaptive` keep a proxy session's own level (another VPN: `Off`), a TUN takes the
stored one. Freeze window (RU
discipline): when a native Direct VPN session crashes with an outbound fault on record (sing-box's
`recent_fault`; a slot session's core crash reads none: the dead core's closed connections fill
Xray's log with failed outbounds, lab F-11, p-live2), restarts of that same
server wait at least `Timings::freeze` (130 s) from the crash instead of the plain backoff, and the
failover (a fresh server) is tried first while that window lasts; a local proxy's server is never
held back (its handshakes are another client's). p-speed: traffic within 30 s before the crash
(`Session.carried`: the egress watchdog saw downloads grow or its idle probe answered, or a
`Confirmations` within 30 s) rules the freeze out (restart at the backoff); a recovery start whose
exit proof got nothing back (`EchoFailure::NoReply`) with a failover available marks that server
quiet, so the sibling comes next (lab live-8 L8-2). Reachability reports
(`ProxyDown` / `Running`) do not stop the tunnel. A separate capture check can end the core as
a crash on `CaptureCheck::Lost`; a competing tunnel alone only changes status.
The direct-VPN watchdog with neither traffic nor outside evidence
sends one echo through the session (5 s per request) before it counts a failure and lets an answer
stand 120 s; a silent session is asked at most once a minute (lab live-7 F3: an idle session is not a
dead one). In both captures this echo goes through the core's dedicated `live-check-in`
(`Engines::egress_core`, its credentials, no settle), not the user-facing mixed inbound.
The user's rules do not apply to this probe.
Speed (p-speed): every start step logs its time at info (`capture prepared`, `upstream planned`,
`capture began`, `slot A accepts`, `slot A exit proven` / `native exit proof`, `sing-box ready`,
`capture ready`, each `echo request`). A provider graph whose entry is a balancer proves its exit
with a settle point (`settle_of`: the burst observatory's ping timeout, default 5 s, at most 10 s,
+ 0.5 s) and records the slot as `balanced`: an in-place switch to it confirms on any answer
through the tunnel (its members exit from several addresses, lab live-8 L8-1). Under a block the
protection already holds (a recovery or a protected restart, guard != Off) the core and its capture
start beside slot A's exit proof; a first start proves first (conn5). speed3 (Lane A): a Proxy
start, a crash recovery of the same server and a TUN start under «Строгий» run beside too (a
failover sibling with the kill switch Off keeps the order; so does a restart built from the last
start after a recovery, `restart_with_last` / `restart_adaptive`, which inherits its `Recovery`
origin: only the crash restart itself, `Actor::recovering`, counts, speed3-a4), and the inputs snapshot and routing are
part of the core's way up, so the proof runs from slot A's accept. A crash recovery also takes the
server's own traffic through slot A of the new core (bytes back, Clash API) as its proof; when the
handshake budget has no slot at once the echo waits for one only after 3 s without traffic (lab
L10-2); so does a user's start whose capture is held from before (`prior`: a preserved stop, a failed
start that kept protection; its programs reach the new core), lab live-13 L13-2. A fresh start keeps the
gated echo (nobody is routed into its server before it returns).
Step lines: `slot A exit proof begins start=…`, `handshake slot ms=… request=first|next`,
`slot A proven by its traffic ms=…`, `physical dns read ms=…`, `xray ready by=line|poll`,
`dns warm-up answered ms=… answered=…`. An in-place switch whose
server name has no handshake budget left (`Engines::handshake_wait` not zero) selects the candidate without
a proof of its own and takes the traffic it carries within 3 s as the proof. The 3 s window
includes stalled counter reads and polling delays; a stop can interrupt both. Absent traffic
proof, the candidate gets the skipped probe, behind the budget as before (lab live-7 F4). Proxy capture: the plan guard is the request's kill switch (`off` /
`standard`; `strict` -> `Validation`, `tunnel.runtime.proxy.strictUnavailable`), nothing to engage or
release; the mixed port is kept from the first start until a full stop / failed start (crash
restarts, preserved stops and protected restarts reuse it; an unverified release takes a fresh
one); `check` = the port accepts (3 probes), `Lost` ends the core as a crash. A Tun start without
`RuntimeDeps::tun` -> `Permission`, `tunnel.runtime.tunUnavailable`, before anything runs.
The runtime never calls `Protection::set_level`: the owner of the settings keeps the level in sync.
Server names (before any effect, with `Engines::resolve`): an Xray cold start resolves its graph's
names with `ResolvePath::Direct` (`resolve_server`: DoH / TCP chain, OS resolver, last known
address; a failure fails the start, `engine.xray.resolve.*`), switches with the TUN up via
`dns-bootstrap-in`. A native sing-box profile's dialed names are resolved the same way and pinned
into the fragment: sing-box dials the address while the name stays its TLS server name and
WebSocket / HTTP-upgrade / HTTP host (as sing-box sent them before); its `domain_resolver` could
name only one DNS server (DoH 1.1.1.1). A literal needs nothing; a name that cannot be pinned (no
address, an address the provider's resolver strategy would not dial, gRPC without TLS, Shadowsocks'
v2ray-plugin over TLS without `host`) keeps
sing-box's own lookup and `StartReceipt::warnings` gets `tunnel.runtime.serverNotPreResolved`;
a last known address adds `core.net.resolveLastKnown`.
A native profile's `tls.spoof` / `tls.spoof_method` (provider sing-box JSON) stay in the started
config only when this process is elevated (sing-box needs administrator rights for them);
unelevated they are dropped and `StartReceipt::warnings` gets `tunnel.runtime.spoofDropped(name)`.
`TunStatus::session` carries the Clash secret and the loopback proxy passwords: serde skips it and
`Debug` hides them; never format its fields into a log.

Operation steps (p-connect-live; `runtime/steps.rs`): `TunStatus::steps` is written only by the
recorder (`Actor::publish` keeps it through every whole-status replacement). A start
(`start_run`) begins a `Connect` operation, or continues the `Recovery` its crash began; its steps:
`Address` (a server name: looked up / known ahead from the app's hints), `Xray` (slot A),
`Routing` (only when the inputs snapshot still holds the start up), `SingBox`, `Tun` (Tunnel
mode: up and passing a probe) or `Inbound` (Proxy mode: the mixed port accepts), `Proof` (echo,
or the session's own traffic), with `HandshakeSlot` waiting (`until`) while the proof waits for
the name's handshake slot (`slot_wait::shown`). A switch (`cmd_switch`, admitted) records
`Address`, `Xray` (slot B), `Candidate` (its probe), `HandOver` (the select), `Proof` (after
the select: echo / traffic) and on a failure `Restore`. A crash recovery begins with `Backoff`
(waiting until the restart; a «Подключить» deferred by the freeze window too), `TunGone`
(Tunnel mode; done only when the adapter was seen to go, else stopped), then its start's steps;
a start of origin `Recovery` from outside (the app's failover while the helper service waits)
continues it, its `Backoff` done. A native start whose pre-resolve found nothing ends `Address`
with `EngineLookup`. How a switch ends (p-fix-connectlive `switch_end`): committed = Ok (an old
slot not confirmed stopped is the receipt's Success plus the note `tunnel.runtime.switch.
previousLeft`, and the next switch takes a protected restart, as after a candidate slot left
running); a failure no step owns names it
(`switch.slotBusy` before the stage, `switch.slotStopped` after); a cancel caused by the core's
crash is Failed with `switch.coreExited`, never «Отменено». A stop ends an open operation as cancelled. Each
operation logs one INFO line `operation steps` (op, outcome, ms, `steps = "address 12 ms
looked-up, xray 340 ms slot-a, proof 1210 ms echo"`): kinds, times and notes only, never
names, addresses or keys.

## `switch` — protected upstream switch (used by the runtime)
```rust
pub trait SwitchOps {    // stage / probe(slot, &CancellationToken), select / confirm / stop(slot): async;
    fn alive(&self, slot: Slot) -> bool; fn commit(&mut self, slot: Slot) -> Result<(), AppError>;
    fn is_owner(&self) -> bool; }                                    // calls never overlap; generic, no dyn
pub async fn run_protected_switch<O: SwitchOps + Send>(previous: Slot, candidate: Slot, ops: &mut O,
    cancel: &CancellationToken) -> SwitchReceipt;                    // never errs: failures in the receipt
```
The runtime's ops (speed3): admission compares `Capture::compat` keys (every routing input, S3-10). A
user's switch (`Origin::User`) to a server with fresh evidence (`InputsSource::server_facts` or
`Failover::fresh`) skips the probe: select, then one proof within `Timings::confirm_candidate` (2 s, no
hedge, never longer): the candidate's own downloads, else one echo through the core; any exit counts.
A fresh candidate whose balancer has not judged its members yet is probed first instead (speed3-b2:
a frozen candidate holds the user's traffic for 2 s at most). Failure restores the previous slot as
before. Every other switch probes first; a spent handshake budget proves by traffic. A slot without a
recorded exit (proven by traffic) is re-proven by any answer. When an exact address match
is required, IPv4 and its IPv4-mapped IPv6 spelling compare equal; a different exit still fails.
Every proof after the select (candidate and the retained previous slot) echoes through the core's
probe inbound `live-check-in` in both captures (`Engines::egress_core`, its credentials; always to the
selector, ahead of every rule of the user's): never the capture's own way in (speed3-b1: the proxy
capture's mixed inbound follows the user's «Не через прокси» and direct rules; lab L11-3: through the
TUN the echo's lookup rode the core's DoH connection the select cut). A session without that inbound
is not switched in place (every direct-VPN run has one). The probe-first candidate's confirm also
counts its own downloads (any exit) and waits out an echo that got nothing back until
`2 x confirm_candidate`; a balanced candidate whose observatory has not judged yet (`settle_of`,
counted from the slot's start) is asked again at its settle point and given 8 s after it. A staged
slot has no recorded exit until its proof. `stage` takes the request's hints for the candidate's
names (S3-10 (b); filtered like a lookup), then what this process holds (lab L11-4,
`vpnte_core::resolve::recall`: the app's names resolved ahead, a recent session's; an ahead lookup in
flight is joined for up to 1 s; filtered alike) and asks only the rest through `dns-bootstrap-in`; a
switch that fails at stage, probe or confirm drops the recalled names (`drop_names`).
`pub fn runtime::dial_failed(&SwitchReceipt) -> bool` is that rule (outcome `Failed` with a failure at
`Stage` / `Probe` / `Confirm`); the app drops the hints a switch carried by it (speed3-a1). Step lines:
`switch admitted`, `candidate resolved` (`ms`, `asked`), `candidate config built` (ms), `switch: the
candidate's balancer settles first` (`ms`), `switch: the candidate carries traffic`, `switch: the
candidate's echo got nothing back` (probe first; select first keeps `switch: the fresh candidate …`),
`switch: the fresh candidate's balancer has not settled: probe first`.

## Main flows
```rust
// Illustrative in-process wiring without the service. In the app, remote::Split routes
// Tunnel mode to the installed helper. local_protection is Some only when this process
// owns WFP and has started it; app supplies the implementations of the traits.
let runtime = TunnelHandle::spawn(RuntimeDeps {
    engines: Arc::new(RealEngines::new(singbox_exe, xray_exe, Some(logs_dir))),
    tun: local_protection.map(|p| Arc::new(TunCapture::new(p)) as Arc<dyn Capture>),
    proxy: Arc::new(ProxyCapture::new()),                  // Soft: always available
    inputs: app.clone(),                                   // impl InputsSource over the stores
    failover: Some(app.clone()), confirmations: Some(app.clone()),
    timings: Timings::default(),
});
let lifecycle = Lifecycle::spawn(LifecycleDeps {
    runtime: Arc::new(runtime), profiles: app.clone(), soft: app.clone(), monitor: app.clone(),
    forensics: app.clone(), proxies: app.clone(), notifier: app.clone(),
    history: History::open(&data_dir), settings: settings_store.clone(),
    always_available: Arc::new(AtomicBool::new(false)), // no helper in this example
    foreign_vpn: Arc::new(SystemForeignVpn),
});
lifecycle.fault(FaultState::Unknown);                      // only when start-up recovery found leftovers

// UI "connect" / "disconnect" / server change
let target = ConnectTarget::SoftVpn { profile_id: None };   // the active server; Hard: DirectVpn
let done = lifecycle.connect(ConnectReq::new(target, Owner::Manual, Source::Ui)).await?;  // done.warnings
lifecycle.disconnect(DisconnectReq::new(StopCause::User, Owner::Manual, Source::Ui)).await?;
lifecycle.switch_upstream(SwitchReq::new("srv-b", Owner::Manual, Source::Ui)).await?;
lifecycle.restart_with_last("settings changed", Owner::Manual, Source::Ui).await?;

// state for the UI: snapshot() (TunnelSnapshot), session() (SessionView), events() (Up / Ended);
// runtime details (pid, warning, uptime, endpoints): the runtime's status() watch.
// quit: let report = lifecycle.shutdown(Duration::from_secs(10)).await;
```
Errors: show `ConnError::user_msg()`; `kind() == Cancelled` is quiet; `Timeout` means the lane keeps
cleaning up in the background. `Done::warnings` / `ConnError::warnings` are extra messages.

## What callers must handle
- **Notices** arrive only through `Notifier::notify(notice, kind)` (title / body are `Msg`s under
  `tunnel.lifecycle.notice.<name>`): `connected`, `restored` (a runtime reconnect after an outage
  the user was told about), `disconnected`, `stopFailed` (never for the app-quit stop: the process
  exit ends what this app ran and the service keeps or ends its own run; the `ShutdownReport` logs
  it, p-owner-logs O-1), `stopped` (unexpected end; body =
  outcome headline), `paused` / `keyRejected` / `reconnecting` (one per outage, after 10 s, its
  body chosen by what holds: `paused.manual`, `reconnecting.{body,direct,other}`; see
  the kill-switch paragraph), `failover` (`name`: the sibling that started, `from`: the
  crashed server; once per failover, when the session follows the sibling; body `body` = outbound
  faults on record, `bodyRestarts` = the restart budget spent, `bodySwitched` = no session named
  the crashed server any more; "switched to", never "connected": the state confirms the run),
  `keptBlocked` / `keptSoftBlocked` (a `keep_protection` stop left the
  kill switch blocking), `restartFailed` (body = runtime warning),
  `internalError` (a lane effect panicked: the lane is released, A-01; whatever the start brought
  up is stopped by the recovery stop), `softRestored` (a Soft engine was lost for good and the
  runtime let it go: the tweaks were rolled back, programs connect directly; the only notice of
  that end). A Soft connect sends `softConnected` instead of `connected`; under «Только выбранные
  приложения» (`Settings::app_scope == OnlyListed`, read when the run comes up) `connected`,
  `softConnected` and `restored` carry `bodyListed` (appsplit-b2). Rotation, schedule and
  tray toasts are their owners'. The notifier applies the user's
  `NoticeKind` switches; the lifecycle does not.
- **`maintenance`** past the 120 s lane budget: the action is dropped, the caller gets
  `ConnError::Timeout` (`tunnel.lifecycle.lane.maintenanceTimeout`) and the state reads `unknown`
  (its changes are unproven; cleanup is owed, as after `fault(Unknown)`).
- **`SessionEvent`**: `Up` (also for a continued session after a switch / restart / auto-restart),
  `Ended { outcome }` after the row was written; automation maps user-stop / schedule ->
  requested, app-quit -> shutdown, else fault.
- **Inputs to feed**: `resumed()` (resume / unlock), `network_changed(..)`, `leak_detected()`,
  `fault(..)` (recovery report, panic hook), `adopt(owner)` (a higher owner takes the session).
- **Runtime `TunnelEvent`s** are consumed by the lifecycle; others may read `status()` and
  `Status(..)` / `Warning(..)` for display. A lagged receiver resyncs from `status()`.

## i18n keys (fragments in `locales/`, all under `tunnel.`)
| Prefix | Produced by | Args |
| --- | --- | --- |
| `tunnel.warning.{foreignTunUnverified,releaseUnverified}` | `TunWarning::msg` | — |
| `tunnel.runtime.{alreadyRunning,actorGone,notRunning,noLastStart,previousNotStopped,proxyAddressInvalid,proxyNotListening,profileUnusable,egressUnknown,exitSilent,fullStopRan,stopIncomplete,restartStopFailed,restartCancelled,switchUnconfirmed}` | runtime errors / warnings | `addr` (`proxyNotListening`) |
| `tunnel.runtime.tunSetup.{adapter,protection,routes}` | TUN bring-up failures (`TUN_SETUP_KEY_PREFIX`) | — |
| `tunnel.runtime.serverNotPreResolved` | start warning: a native server name keeps sing-box's own lookup | — |
| `tunnel.runtime.tunUnavailable`, `tunnel.runtime.proxy.{strictUnavailable,notAccepting}` | strategy refusals, proxy readiness | `port` (`notAccepting`) |
| `tunnel.runtime.cleanup.{exitUnproven,xray,protection}` | compensation / stop warnings, `Error{warning}` | — |
| `tunnel.runtime.watchdog.{proxyDown,upstreamDown,slotExited}` | `ProxyDown{reason}` (TUN capture) | `addr` / `name` / — |
| `tunnel.runtime.watchdog.proxyMode.{proxyDown,upstreamDown,slotExited}` | the same under the proxy capture (no "traffic held in the TUN" claim) | `addr` / `name` / — |
| `tunnel.lifecycle.lane.*`, `.server.{none,unavailable}`, `.soft.*` | `ConnError` messages | — |
| `tunnel.lifecycle.outcome.*` | lifecycle headlines of ended sessions | — |
| `tunnel.lifecycle.notice.<name>.{title,body}` | notices (above) | per notice |
| `tunnel.outcome.verbatim`, `tunnel.outcome.headline.*` | `SessionOutcome::headline` (plurals on `count`) | `text`, `code`, `count`, … |
| `tunnel.history.{invalidEntry,legacyDropped}` | `History::add`, `LegacyImport::warning` | `count` |

## Elevation and privilege model
Tunnel mode runs in the installed helper service `vpnte-service`, or in an elevated app
without the service. The helper owns WFP while installed, even for an elevated app.
Proxy mode stays in the user process. See [the service API](../service/API.md) for the
named-pipe protocol, installation and trusted-engine checks.

Needs nothing: `api`, `fsm`, `outcome`, `history`, `lifecycle`, `switch`; of the runtime the actor,
`RealEngines` (spawning sing-box / Xray, Clash API, IP echo, listener owner lookup), the whole
`ProxyCapture` (Soft mode: loopback mixed inbound; proven unelevated by
`runtime/tests/live.rs`) and `TunCapture::prepare` / `check` (adapter and registry reads). Needs
elevation: the TUN capture. Without local protection the app passes `RuntimeDeps::tun = None`
to its local runtime. A Hard start on that runtime answers `Permission`
(`tunnel.runtime.tunUnavailable`) up front. The paragraph below describes a hypothetical
`TunCapture` supplied to an unelevated process anyway.
sing-box creates the Wintun adapter (administrators only) and `TunCapture::begin` / `ready` /
`lost` / `release` change winnet's WFP `Protection`. Nothing checks elevation up front (libraries
never self-elevate, CONTRACT §1), so an unelevated start ends like this:
- kill switch `standard` / `strict` or leak protection on: `begin` (`connect_begin`) fails with
  `ErrorKind::Permission` (winnet `AccessDenied`) and the start is refused before any engine runs;
- kill switch `off` and leak protection off: no WFP filter is wanted, nothing refuses the start, and
  it fails when sing-box cannot create its adapter: sing-box's exit (`engine.process.singboxExited`,
  kind `Internal`), not `Permission`. Hence the app must not supply `tun` unelevated.

The runtime receives `RuntimeDeps` (trait objects the host builds) and `StartRequest`.
Its status watch, events and receipts are in-process types. `TunStatus` omits `session`,
`native_session` and `domain_rules` from its own serialization. For communication with the helper use `vpnte_service::proto`:
versioned requests, replies and events with explicit wire mirrors and length-prefixed JSON,
not direct serialization of runtime types.

## Not implemented / not run
- Operation steps (p-connect-live) were run with the fake engines only (virtual time): the real
  engines' step times on a real connect, switch and recovery are for the lead's sandbox lab. A
  failover's sibling search and a local upstream proxy's check have no step of their own.
- Local-proxy full-tunnel validation (public IP via the proxy vs direct): a probe before
  `connect`, not in the runtime (it only checks the listener and its owner).
- Routing-plan decision table and bootstrap routes; engine log size rotation; the window focus of
  the crash table (the app's).
- Not enforced here (the app's automation `Coordinator`): holder check on `disconnect`, restoring
  the previous server after a failed `rotate` (see `lifecycle`).
- Not run here: `tests/e2e_tun.rs::elevated_tun_session_end_to_end` (needs elevation; CI runs
  `cargo test -p vpnte-tunnel -- --ignored elevated_`), so `TunCapture` and `RealEngines`' network
  reads run only there. The test detaches from its inherited console first (the engines' graceful
  CTRL_BREAK stop needs a console-less caller, as the GUI app is; it skips when its output is a
  terminal), asserts that sing-box ended by itself (`last_exit().graceful`, `!forced`) and, when
  the interface outlives the 15 s wait, prints its row (alias, oper status, addresses) before
  failing. The runtime alone does not remove the Windows Firewall rule
  `sing-tun (<engine path>)` added by sing-tun's `mixed` stack. Service uninstall handles
  rules for engines in the service folder (see [the service API](../service/API.md)).
- Soft mode against the real per-user system proxy: not run (the `SoftProxy` is the app's tweak
  journal; every test uses a fake). The real unelevated proxy capture IS run
  (`runtime/tests/live.rs`: sing-box + `RealEngines` + `ProxyCapture`, loopback only).
- Not exercised by tests: the lifecycle's session rule "wall-clock end, monotonic duration" under a
  moved system clock (§7.11 calendar correction); the race "stop queued while the crash backoff fires"
  (`select!` picks among ready branches; covered by reasoning and `stop_cancels_a_pending_restart`).
- Freeze window limits: sing-box's `recent_fault` reads its last 500 lines without an age limit,
  so an old fault can still hold a restart back (at most `freeze`); the active Xray slot's own
  restarts (0.5 / 2 / 5 s, sing-box still up) do not consult the window: a restarted Xray dials
  nothing by itself, and a slot that keeps dying ends as a crash, whose restart does.
- Open risk, not verified (needs an elevated start / stop / start): winnet's
  `alias::connection_names` counts registry names of absent adapters, so a TUN that leaves its
  `Connection` key behind makes every connect pick the next alias until `aliasExhausted` (fix
  belongs in winnet).

## WP-12 lab: AmneziaWG sessions on mihomo (feature `lab`; absent from production builds)
`lab = ["vpnte-engine/lab"]`. The app opens the gate (`vpnte_engine::lab::activate`) and hands
the exe: `RealEngines::with_mihomo(exe, runs_dir)` (sweeps stale run dirs; without it a mihomo
start answers `tunnel.runtime.mihomo.unavailable`). `Engines` gains `start_mihomo(config, socks,
controller, cancel) -> AppResult<Arc<dyn CoreProc>>` (ready, or nothing left running).
A start whose `choose` gives `Engine::Mihomo` (AmneziaWG, gate open):
1. Tunnel mode -> `Validation`, `tunnel.runtime.mihomo.tunUnavailable`, before any effect
   (`core_adapter::capabilities(Mihomo).tun_capture == false`: mihomo.exe would need a direct
   route and a WFP permit; not built).
2. `preflight` (bounds + what mihomo cannot express, exact list), peer names resolved with
   `ResolvePath::Direct`, the loopback endpoints allocated (SOCKS5, hop, controller), config
   translated (`Applied` logged).
3. After `Capture::begin`: mihomo started and ready (held for the compensation), then the
   egress echo through its authenticated SOCKS5 listener under the `HandshakeGate`. Any HTTP
   answer that came back is the proof (an echo service's error page included: connected, address
   unknown). Nothing back (or too late for the 4 s budget) -> `Network`,
   `tunnel.runtime.mihomo.noTraffic`; the run died meanwhile -> `engine.lab.process.exited`; a
   budget deferral or a cancel passes through as itself. On failure the compensation stops
   mihomo and sing-box never runs. mihomo confirms SOCKS CONNECTs before it dials: only an answer
   is proof.
4. sing-box with `HopEndpoint::upstream()` (the run's keyed Shadowsocks 2022 hop; UDP inside it
   as UDP-over-TCP, QUIC rejected as for every local proxy), mihomo's ports kept out of its
   listeners; the actor supervises one chained core: a stop ends sing-box then mihomo, either one
   exiting is the session's crash (the other half is terminated), `recent_fault` reads mihomo
   first. The pair is supervised only once sing-box is ready (sing-box's readiness races mihomo's
   exit), so a sing-box retry after a port race chains the same, untouched mihomo run; mihomo
   dying during that readiness fails the start with `engine.lab.process.exited`.
The receipt / status carry `EngineRun { kind: Mihomo, reason: Some(SelectReason::Amneziawg) }`. A
server switch to or from an AmneziaWG server is a protected restart (no in-place switch).
Not run here: a real AmneziaWG server (tests use fakes here and a silent loopback peer in the
engine crate); mihomo.log is not in `log_files` of the session.
