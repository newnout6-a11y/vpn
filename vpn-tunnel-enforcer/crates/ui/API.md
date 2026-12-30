# vpnte-ui — API

Dioxus 0.7.10 desktop UI (WebView2): window frame, shell, the start page («Пломба»), the mascot, the
tray and every other page. The crate never calls backend crates: each page defines plain view-model
types and an `XxxApi` trait; the app (`vpnte-app`) implements the traits over the backend and hands
them to the UI as contexts. Depends on `vpnte-base` and `vpnte-view` only. Nothing in this crate needs
or requests elevation (the app runs as the user; see Elevation).

Module map (all public paths are `vpnte_ui::<module>::…`):

| Module | What | API trait / main component |
| --- | --- | --- |
| `assets`, `lang`, `theme`, `launch` | frame: embedded assets, i18n, theme, window + WebView2 | `launch::launch` |
| `hooks` | `use_watch`: a `watch::Receiver` as a signal | — |
| `units` | `format_bytes`: the one byte-size format of every page | — |
| `pages`, `shell` | page ids, navigation, page registry, title strip + sidebar | `shell::Shell` |
| `widgets` | shared controls, `Toasts`, `JobSlot`, `Load<T>`, `UiError` | `widgets::ToastHost` |
| `dashboard` | start page | `DashboardApi` / `Dashboard` |
| `panels` | panel row of the start page (traffic, servers, external proxies) | `PanelsApi` / `SwissPanels` |
| `mascot` | «Пломбик» overlay and its event bus | `MascotHost`, `MascotBus` |
| `tray` | tray icon, menu, close / quit flow | `TrayApi` / `TrayHost` |
| `servers` | Servers page | `ServersApi` / `ServersPage` |
| `settings` | Settings page | `SettingsApi` / `SettingsPage` |
| `logs` | Logs page (history, journal viewer) | `LogsApi` / `LogsPage` |
| `availability`, `speedtest` | Availability and Speed test pages | `AvailabilityApi`, `SpeedTestApi` |
| `schedule`, `split_tunnel`, `traffic_history` | Schedule, Apps (split tunnel), Traffic history | `ScheduleApi`, `SplitTunnelApi`, `TrafficHistoryApi` |
| `maintenance` | Repair page (advanced mode) | `MaintenanceApi` / `MaintenancePage` |
| `wizard` | first-run wizard overlay | `WizardApi` / `Wizard` |

Root: `pub const LOCALES: &[(&str, &str)]` — this crate's locale fragments as `(ru_json, en_json)`,
one per work package in file-name order.

## Conventions shared by every `XxxApi`

```rust
#[async_trait::async_trait(?Send)]
pub trait XxxApi: 'static {
    fn state(&self) -> tokio::sync::watch::Receiver<XxxSnapshot>; // one Clone + PartialEq snapshot
    async fn action(&self, ...) -> vpnte_base::AppResult<T>;       // called from spawn / JobSlot
}
```
- Handed down as a root context `Rc<dyn XxxApi>`; components call `use_context::<Rc<dyn XxxApi>>()`.
- Pushed state: the page root subscribes once (`hooks::use_watch(|| api.state())`). Publish a change
  through the `watch::Sender` *before* the action that caused it returns.
- State-changing work runs in the backend's own task (`tokio::spawn`), so it completes even when the
  page is left while the call is pending; a dropped future must not cancel a mutation. Calls that take
  a `CancellationToken` stop when it fires and return `ErrorKind::Cancelled` (shown silently).
- Errors are `AppError` with a `Msg`; the UI renders `err.user_msg()` through the catalog and never
  formats backend text. View models hold display data only: never secrets, no Dioxus types.
- Every `XxxApi` has a demo implementation (`<module>::demo::Demo…` or `Demo…Api`) with realistic fake
  data and short delays, used by the `demo_*` binaries and the tests.

## Startup (the app's `main`)

```rust
// Only when the process happens to be elevated (development, CI), first thing in main: WebView2
// must not inherit the user's overrides. The shipped app never runs elevated.
unsafe { vpnte_ui::launch::scrub_webview2_env() };
// Once, BEFORE launch() (later calls are ignored). Built in first: the old app's catalog
// (assets/locales) and vpnte_ui::LOCALES; then these layers, later ones overriding earlier ones.
let mut layers = vec![(
    include_str!("../../base/locales/base.ru.json"),   // canonical errors.* texts of vpnte-base
    include_str!("../../base/locales/base.en.json"),
)];
layers.extend_from_slice(vpnte_view::LOCALES);          // + every backend crate's LOCALES
vpnte_ui::lang::init_locales(&layers);
let options = LaunchOptions {
    lang,                                  // stored language, else lang::os_lang()
    theme: Theme { mode, custom },         // stored theme: Palette::complete(mode, |k| colors.get(k)) for custom ones
    start_hidden,                          // autostart to tray
    data_dir,                              // default %LOCALAPPDATA%\VPN Tunnel Enforcer\WebView2; an elevated run needs its own folder
    ..LaunchOptions::default()             // title APP_NAME, 1100x720, min 860x600
};
launch(options, App, move || vec![        // never returns; called once, inside our tokio runtime
    Box::new(Rc::new(dashboard_api) as Rc<dyn DashboardApi>),
    Box::new(Rc::new(panels_api) as Rc<dyn PanelsApi>),
    // … one Rc<dyn XxxApi> per trait below, plus Rc<dyn TrayApi> …
]);                                        // Vec<Box<dyn RootContext>>: any Clone + 'static value
```
`launch` registers the UI locales itself if nobody did (safety net), shows a message box and exits
with code 3 when the WebView2 runtime is missing, runs a 4-worker tokio runtime (threads `backend`;
every Dioxus task stays on the main thread), and keeps `<html lang>`, `data-theme`, the palette and
the window background in sync with `lang::LANG` / `theme::THEME` / the OS theme.

`start_hidden` hides the WebView2 controller too and sets its memory level to Low at the first render
(as hiding to the tray does; wry creates the controller visible whatever the window is), so a start
in the tray never renders the page; `tray::show_window` restores both.

A hidden or minimised window keeps its VirtualDom running: dioxus-desktop 0.7.10 builds every window
hidden on Windows, so its interpreter applies and acknowledges edit batches at once, never in animation
frames. A later launch, a toast click and the installer's shutdown do not depend on it anyway: they
reach the window through the root's `tray::WindowBell` (p-exit-gate).

When the page's renderer or the WebView2 browser process dies (`ProcessFailed`), the window is
rebuilt (p-webview-recover): a new window with a new VirtualDom over the same root contexts (each
VirtualDom gets a clone of every context: `RootContext`, so build the backend once in the closure
and hand out cheap handles), in the old window's place and state (shown or in the tray, maximised,
minimised, focused), with the language and theme shown before the crash. The crashed window hides at
once; a dead renderer's window opens a stand-in page (the app's page with `?recover`; a script
registered at start acknowledges every edit batch there and never announces the page) so its
VirtualDom keeps running, tray and Quit included, until the new window has mounted; then it closes
and the tray hands over. After a dead browser the new window waits for the environment's
`BrowserProcessExited` (at most 10 s). At most 3 automatic rebuilds per 10 minutes; beyond that, or
when a new window does not mount within 30 s, the window stays hidden as the crash left it (logged)
and the next request to show it (the tray's «Показать окно» or icon click, a second launch, a toast
click) builds a new one. The tray's Quit during a rebuild after a dead renderer closes the new
window (the old VirtualDom runs the quit). A hang is only logged; helper processes are restarted by
WebView2. The caller's root mounts again in a rebuilt window: state that must survive (receivers of
one-shot channels, the page shown) belongs in a root context, not in the root's hooks. Verified by
unit and VirtualDom tests (the limit, contexts per VirtualDom, the app's wiring across a remount); a
real crash has not been run since the rebuild (manual check: `.tmp/uiperf/crash.ps1`, see
`progress/p-webview-recover.md`).

## The app's root component

```rust
fn App() -> Element {
    Toasts::use_provider();                                     // the app-wide toast queue
    use_mascot_bus_provider();                                  // optional: the dashboard provides one otherwise
    let advanced: Signal<bool> = /* settings: advanced mode, kept in sync with the store */;
    let registry = use_hook(|| {
        let mut r = PageRegistry::new();
        r.register(Page::Dashboard, dashboard::Dashboard)
            .register(Page::Apps, split_tunnel::SplitTunnelPage)
            .register(Page::Servers, servers::ServersPage)
            .register(Page::SpeedTest, speedtest::SpeedTestPage)
            .register(Page::Availability, availability::AvailabilityPage)
            .register(Page::TrafficHistory, traffic_history::TrafficHistoryPage)
            .register(Page::Schedule, schedule::SchedulePage)
            .register(Page::Logs, logs::LogsPage)
            .register(Page::Settings, settings::SettingsPage)
            .register(Page::Maintenance, maintenance::MaintenancePage);
        r
    });
    webview_errors::use_script_errors();                        // p-tails-a: page script errors -> app log
    rsx! {
        TrayHost {                                              // tray icon, close / quit flow
            Shell {
                version: env!("CARGO_PKG_VERSION"), advanced, registry,
                start,                                          // a rebuilt window: the page shown before
                overlays: rsx! { Wizard {} },                   // + the app's shutdown overlay, if any
                toasts: rsx! { ToastHost { close_label: t!("common.close") } },
            }
        }
    }
}
```
An unregistered page shows a neutral placeholder; a page whose render fails shows «Не удалось
показать страницу.» with «Повторить» while the shell stays usable. `Page::Maintenance` is reachable
only while `advanced` is true; switching it off leaves Maintenance for the Dashboard and unmounts it.
`TrafficHistory` and `Logs` are mounted only while current; every other page stays mounted (hidden)
after its first visit. Completed maintenance results, traffic search and log selections survive
remounts in window memory, not in preferences. A technical line is restored only if its source,
offset and content still match. The title-strip clock runs only while the window is visible.

## Frame: `assets`, `lang`, `theme`, `launch`, `hooks`

```rust
// assets — crates/ui/assets/** embedded, served on the custom protocol `app` (http://app.localhost)
pub const ORIGIN: &str; pub const CSP: &str;
pub fn file(path: &str) -> Option<&'static [u8]>;                  // "css/base.css", "locales/ru.json"
pub fn serve(id: WebViewId, req: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>>;
pub fn index_html(title: &str, lang: Lang, theme: &Theme, scheme: Scheme) -> String;

// lang — catalog = old app's strings + vpnte_ui::LOCALES + the app's extra layers
pub use vpnte_base::i18n::Lang;
pub static LANG: GlobalSignal<Lang>;                                // write to switch the UI language
pub fn os_lang() -> Lang;                                           // Windows UI language: ru -> Ru, else En
pub fn init_locales(extra_layers: &[(&str, &str)]);                 // first call wins
pub fn translate(key: &str, vars: &[(&str, String)], default: Option<&str>) -> String; // subscribes to LANG
pub fn tr(msg: &Msg) -> String;                                     // subscribes to LANG (render code)
pub fn translate_now(key: &str, vars: &[(&str, String)]) -> String; // no subscription (handlers, tasks)
pub fn tr_now(msg: &Msg) -> String;                                 // no subscription (toasts, clipboard)
vpnte_ui::t!("key") / t!("key", "Default") / t!("key", count = n, name = x)

// theme
pub enum ThemeMode { Light, Dark, System /*default*/ }  // resolve(os_dark) -> Scheme, name(), from_name()
pub enum Scheme { Light, Dark }                         // name(), is_dark(), paper(), ink()
pub struct Rgb(pub u8, pub u8, pub u8);                 // from_hex("#rrggbb"), hex(), channels(), rgba()
pub struct Palette { background, sidebar, card, card_elevated, accent, text, text_secondary,
                     text_muted, border, border_strong, success, warning, danger: Rgb }
impl Palette { const LIGHT; const DARK; fn builtin(Scheme); fn levels(&self) -> [Rgb; 13];
               fn complete(mode: ThemeMode, colors: impl Fn(&str) -> Option<&str>) -> Palette }
pub const LEVELS: [(&str /*ThemeConfig key*/, &str /*css var*/); 13];
pub struct Theme { pub mode: ThemeMode, pub custom: Option<Palette> }  // builtin(mode), palette(scheme)
pub static THEME: GlobalSignal<Theme>;                  // write to switch (SettingsApi::set_theme does)
pub fn scheme() -> Scheme;                              // resolved light / dark, reactive
pub fn os_prefers_dark() -> bool;  pub fn accent_hover(Rgb, Scheme) -> Rgb;  pub fn vars_css(&Palette, Scheme) -> String;

// launch
pub const APP_NAME: &str = "VPN Tunnel Enforcer";
pub struct LaunchOptions { pub title: String, pub size: (f64, f64), pub min_size: (f64, f64),
    pub start_hidden: bool, pub data_dir: PathBuf, pub lang: Lang, pub theme: Theme }  // Default, demo(name, &DemoArgs)
pub fn launch(options: LaunchOptions, root: fn() -> Element, contexts: impl FnOnce() -> Vec<Box<dyn RootContext>>) -> !;
pub trait RootContext: 'static { fn provide(&self) -> Option<Box<dyn Any>>; fn reusable(&self) -> bool }  // blanket: T: Clone + 'static
pub fn once(context: Box<dyn Any>) -> Box<dyn RootContext>;  // a type-erased context: first window only, no rebuild after a crash
pub unsafe fn scrub_webview2_env();                     // only if elevated: first thing in main, single-threaded
pub fn desktop_config(&LaunchOptions) -> Config;  pub fn set_cloaked(&Window, bool);
pub fn apply_min_size(&Window, (f64, f64));  pub fn harden_webview(&DesktopContext);  // the frame calls both once at start
pub fn set_window_background(&DesktopContext, Rgb);    // window + WebView2 default background (wry's setter)
pub struct DemoArgs { pub theme, pub lang, pub size: Option<(u32, u32)>, pub scene, pub page: Option<String> } // parse()

// hooks
pub fn use_watch<T: Clone + PartialEq + 'static>(subscribe: impl FnOnce() -> watch::Receiver<T>) -> Signal<T>;

// units
pub fn format_bytes(bytes: u64) -> String;   // "1023 B", "1.5 KB", "4.8 MB", "2.2 GB", "1.5 TB" (base 1024)
```
The window is frameless with an HTML title strip (no Snap Layouts flyout on the maximise button).
Close = Dioxus' default (exit) until `TrayHost` switches it to hide-to-tray. Theme persistence and
custom-theme CRUD belong to the app; the UI takes a `Theme` value. The frame keeps Windows'
`WM_ENDSESSION` from tao's hidden event-loop window (`launch::session_end`, a subclass on the
"Tao Thread Event Target" window): tao 0.34 would move its runner to `Destroyed` there while
dioxus still polls, and the next poll panics «cannot move state from Destroyed» (lab L9-3); the
process simply runs until Windows ends it (the soft-values rollback has its own window).

### Page script errors: `webview_errors` (p-tails-a)

```rust
pub const PER_MINUTE: usize = 5;   // logged reports per sliding minute; the rest are counted
pub fn use_script_errors();        // once in the root component: window.onerror + unhandled
                                   // rejections -> INFO "page script error" in the app log
#[derive(Default)] pub struct ScriptErrors;   // one page's reports: take(value, now) parses,
                                   // limits and logs one (the hook's loop; the app tests its line)
```
A script started with the root (dioxus eval channel) sends `{kind, message, source, line, col,
stack}`; only an `Error`'s message and stack leave the page (any other thrown or rejected value, a
string too: its type name, tailsa-a3 / fixr3-b1; the tests run the script in Node), at most 30 a
minute; Chromium's "ResizeObserver loop" notice is not sent. The app logs at most 5 a minute
(`suppressed` = how many it turned away before that line) at INFO, so a page error never becomes a
Diagnostics problem (tailsa-b2), every field one line, cut to at most 300 characters between words
(the page cuts the same way: a word the cut would split goes whole, tailsa-a1), and a quoted string
a line leaves open (`"…`, `'…`, `\"…`, cut by either side or by V8's own echo) goes from its
opening quote, as the redaction knows a quoted secret by its closing quote (fixr3-a4): it sees a
secret whole or not at all. The top 6 stack frames, the page's own origins written short
(`page:/…`, `app:/…`: the log redacts URLs, line and column with them). The app log's layer
redacts every string field (`redact::for_log`; the app's `tests/page_script_errors.rs` checks the
line). Nothing changes on screen.

## Shell: `pages`, `shell`

```rust
pub enum Page { Dashboard, Apps, Servers, SpeedTest, Availability, TrafficHistory, Schedule, Logs,
                Settings, Maintenance }          // sidebar order; Copy + Eq + Ord + Hash
impl Page { const ALL: [Page; 10]; fn id(self) -> &'static str /*old ids: "trafficHistory", …*/;
    fn from_id(&str) -> Option<Page>; fn label_key(self) -> &'static str /*"sidebar.<id>"*/;
    fn advanced_only(self) -> bool /*Maintenance*/; fn active_only(self) -> bool /*TrafficHistory, Logs*/;
    fn nav(advanced: bool) -> impl Iterator<Item = Page>; fn allowed(self, advanced: bool) -> Page }
pub struct PageRegistry;                         // Copy; new(), register(page, fn() -> Element) -> &mut Self, get(page)
#[derive(Clone, Copy)] pub struct Nav;           // context: current(), advanced(), go(page)
pub fn use_nav() -> Nav;                         // inside the shell
pub fn use_page_active() -> Memo<bool>;          // own page current && window visible: pause readers when false
pub fn nav_number(index: usize) -> String;       // 0 -> "01"
#[component] pub fn Shell(version: String, advanced: ReadSignal<bool>, registry: PageRegistry,
    #[props(default = Page::Dashboard)] start: Page, #[props(default)] overlays: Element,
    #[props(default)] toasts: Element) -> Element;   // provides Nav and WindowState
#[derive(Clone, Copy)] pub struct WindowState;   // context: visible(), maximized(), focused()
```
A page root is a prop-less `fn() -> Element` and fills the page area (`div.c-swiss.swiss-skin`).
Navigate with `use_nav().go(Page::Servers)`. Hidden pages get `display:none` + `aria-hidden`.
The page area (`div.c-swiss.shell-pages`) is paper; its `<main>` pads 20 px on top (the sidebar's
line, so every page's first block starts there) and 24 px elsewhere, and `.swiss-skin` fills exactly
that. The title strip moves the window with a primary press through Windows' own move loop (tao
`drag_window`: Aero Snap, drag out of maximised); a second press within 500 ms and 4 px maximises or
restores, as on a native caption. No stylesheet declares `app-region` (p-ux-frame, 15.11.2026: in the
installed build WebView2's drag region did not move the window, and it would swallow the press).

## Widgets: `widgets` (shared controls of every page)

Controls (Dioxus components, «Пломба» tokens only): `Button { kind: ButtonKind, … }`, `IconButton`,
`Icon { glyph: IconGlyph }`, `Checkbox`, `Switch`, `Segmented`, `Tabs` (+ `roving_index`), `Modal { size:
ModalSize }`, `ConfirmDialog`, `Badge { tone: Tone }`, `ProgressBar`, `Spinner`, `Field` (+ `FieldCtx`),
`TextInput { kind: TextKind }`, `TextArea`, `NumberInput` (+ `NumberCommit`, `commit_number`), `Select`
(+ `SelectOption`, `SelectState`, `SelectAction`, `SelectKey`, `Indicator`, `Size`), `Table`, `HeadCell`,
`Cell` (+ `Align`, `Sort`), `Panel`, `Row`, `SectionHeader`, `EmptyState`, `Trunc`, `Loading`, `LoadError`.

```rust
pub struct Toasts;                               // Copy handle of the app-wide queue
impl Toasts { fn use_provider() -> Self /*app root, once*/; fn use_context() -> Self;
    fn success/error/warning/info(&self, title: impl Into<String>, description: Option<String>) -> u64;
    fn push(&self, kind: ToastKind, title, description) -> u64; fn dismiss(&self, id: u64);
    fn list(&self) -> Vec<Toast> /*oldest first, subscribes*/;
    fn failed(&self, title: &Msg, err: &AppError); }   // an action's failure: silent when Cancelled, else a
                                                    // warn log + error toast `title` / `err.user_msg()`
#[component] pub fn ToastHost(close_label: String) -> Element;      // into Shell { toasts }; top right on
                                                 // the page grid (56 px from the top, 24 px from the right)
pub const TOAST_TTL: Duration /*4 s*/; pub const TOAST_LIMIT: usize /*20*/;

pub struct UiError { pub kind: ErrorKind, pub msg: Msg }          // From<&AppError>
pub fn use_job<T: 'static>() -> JobSlot<T>;      // one cancellable action slot per button / form
impl JobSlot<T> { fn start(&self, f: impl FnOnce(CancellationToken) -> impl Future<Output = AppResult<T>>);
    fn cancel(&self); fn running(&self) -> bool; fn last(&self) -> Option<Result<T, UiError>>; fn clear(&self) }
pub enum Load<T> { Loading, Ready(T), Failed(UiError) }           // from_result, ready, error, is_loading, map
pub fn use_load<T, F>(fetch: impl FnMut() -> F) -> Loader<T>;     // state(), reload(), refreshing()
```
`JobSlot` is single flight: `start` does nothing while a run is in flight; the run lives in the owner's
scope and its token is cancelled when the owner unmounts; a cancelled run is silent. `Modal` /
`ConfirmDialog` are native modal `<dialog>`s (page behind inert, focus trap, Escape wherever the focus
is, focus returns to the opener); only a press that starts and ends on the backdrop closes them, and
`can_close: false` (a busy `ConfirmDialog`) also stops the browser's own close request.
Floating surfaces (dialogs, the select list, menus, toasts, the settings save bar) take one quiet
treatment from swiss.css: the hairline `1px solid var(--rule)`, `--float-paper`, `--float-shadow`
(light: a soft small shadow; dark: one surface step, no shadow); no hard offset shadows. A hover never
changes the colours of a selected / pressed / current item (`:not(.is-on)` and the like);
`widgets/style_tests.rs` checks both over every stylesheet. `NumberInput`
commits on blur / Enter (`commit_number` clamps), arrows step from the typed text.

## Start page: `dashboard`, `panels`, `mascot`

```rust
// dashboard — root component `Dashboard`; needs Rc<dyn DashboardApi>, Rc<dyn PanelsApi>, Toasts
pub struct DashboardView {
    pub conn: vpnte_view::swiss::ConnView,            // projection of the tunnel lifecycle snapshot
    pub exit: vpnte_view::identity::ExitIp,           // public / exit address from the IP monitor
    pub exit_country: Option<String>,                 // ISO alpha-2 of exit.geo (flag coin)
    pub exit_check: Option<vpnte_view::labels::ExitCheck>, // p-fix-connectlive: the exit reads in
                                                      // numbers; the exit block ticks 1 s while `failed`
    pub firewall: vpnte_view::labels::FirewallStatus, // kill-switch read-back
    pub leak: Verdict,                                // last leak check; NotChecked = none
    pub soft_mode: bool, pub smart_ru: bool,          // settings (apply on the next connect)
    pub foreign_vpn: Option<String>,                  // another VPN's adapter, only while ours is down
    pub engine: Option<EngineLine>,                   // running engine + reason (identity column caption)
    pub autopick: Option<PickLine>,                   // the automatic server choice's step (one strip)
    pub pause: Option<PauseLine>,                     // ks-a: «Интернет на паузе» (strip with two buttons)
    pub no_pause_vpn: Option<String>,                 // ks-a: another VPN carries all traffic: no pause
    pub proxy_taken: bool,                            // ks-b: another program took the system proxy: one line + «Вернуть»
    pub proving_exit: bool,                           // p-live2: a connect proves its exit: caption «Проверяем выход…»
    pub proof_waits_until: Option<UnixMs>,            // L13-2: its proof waits for the server's handshake
                                                      // slot until then: the caption goes on «сервер примет
                                                      // новое соединение через N с» (ticks each second,
                                                      // outside the live region; `ui.dashboard.provingSlot`)
    pub same_exit: SameExit,                          // exit == the address without us, explained: one calm line
                                                      // `SameExit::key()` (never the leak card)
    pub steps: Option<vpnte_view::swiss::steps::StepsView>, // p-connect-live: the operation's steps in
                                                      // place of the ruler (one cell per step: number, label,
                                                      // time; running ticks every 100 ms, waiting counts down,
                                                      // failed in the signal colour with its reason; ended:
                                                      // «Подключено за 2,1 с» + the steps folded); `None` =
                                                      // the ruler as before. With steps the caption's slot
                                                      // countdown is left to the handshake step.
}
pub enum SameExit { No, OtherVpn, Server }  // p-live2: another VPN here (`ui.dashboard.sameExit`); p-wire5 L10-7:
    // our exit proof saw this server leave from that address (`ui.dashboard.sameExitServer`)
pub struct EngineLine { pub engine: Engine, pub reason: Option<Msg> }  // «Xray · REALITY» under the node
pub struct PickLine { pub title: Msg, pub body: Option<Msg> }  // step; during retries what traffic does;
    // the strip's «Отменить» calls `end_autopick` (ends the automatic choice, never the session)
pub struct PauseLine { pub next_attempt: Option<UnixMs>, pub manual: bool, pub key_rejected: bool }
    // countdown target; manual: nothing retries by itself (asks for «Подключить», fix-ks); the key reason
pub trait DashboardApi: 'static {
    fn state(&self) -> watch::Receiver<DashboardView>;
    async fn connect(&self) -> AppResult<()>;                     // returns when the attempt is over
    async fn disconnect(&self) -> AppResult<Option<Msg>>;         // Some(w): off, recovery warned
    async fn cancel(&self) -> AppResult<Option<Msg>>;             // connect / switch in flight
    async fn end_autopick(&self) -> AppResult<()>;                // the strip's «Отменить» (psmall-b1)
    async fn set_smart_ru(&self, on: bool) -> AppResult<()>;
    async fn run_leak_check(&self) -> AppResult<Verdict>;         // verdict also lands in `leak`
    async fn copy_ip(&self, ip: IpAddr) -> AppResult<()>;
    async fn recheck_firewall(&self) -> AppResult<()>;            // result via `firewall`
    async fn release_kill_switch(&self) -> AppResult<()>;         // remove our filters after a session
    async fn retry_now(&self) -> AppResult<()>;                   // ks-a: «Подключить» in the paused state
    async fn reclaim_proxy(&self) -> AppResult<()>;               // ks-b: «Вернуть» on the system-proxy line
}
pub mod demo { pub enum DashScene { Disconnected, Connecting, Connected, …21 scenes };
    pub struct DemoDashboard; impl DemoDashboard {
        fn handle(scene) -> (Rc<dyn DashboardApi>, Rc<dyn PanelsApi>, DemoStart) } }
```
App duties: publish `conn.cancelling` the moment `cancel` is called; every transition clears `leak`;
`foreign_vpn` only while our tunnel is down; `exit_country` from the geo lookup. The page renders the
mascot inside the slab (render no second `MascotHost`) and binds Ctrl+Enter to the power button
(ignored inside open dialogs and when a control already handled the key). With "Always" in force
(the root `Rc<dyn SettingsApi>`'s kill-switch view: level `Strict` and `always_available`; ks-d)
the paused strip's second button reads «Выключить «Всегда»» and calls
`SettingsApi::set_kill_switch_level(Standard)` instead of disconnecting, and `foreign_vpn` gets
one more line, «Выбрать программу…» (`pick_app` + `add_exception`, once per VPN per run). Without
a `SettingsApi` in context (the demo) both stay as without "Always".

```rust
// panels — the row under the slab, rendered by Dashboard (`SwissPanels { local_pings, active, on_mascot, on_notice }`;
// `active: Option<Memo<bool>>` pauses the proxy health refresh while false, the dashboard passes use_page_active())
pub trait PanelsApi: 'static {
    fn traffic(&self) -> watch::Receiver<vpnte_view::traffic::TrafficSample>; // once a second while the engine runs
    fn servers(&self) -> watch::Receiver<ServersView>;
    fn proxies(&self) -> watch::Receiver<ProxiesView>;
    async fn ping_one(&self, id: &str) -> AppResult<Option<u32>>;            // None = no answer
    async fn ping_all(&self) -> AppResult<()>;                               // results via servers()
    async fn select_server(&self, id: &str) -> AppResult<Selected>;          // publish active_id first
    async fn proxy_start(&self, slot: u16, profile_id: &str) -> AppResult<ProxiesView>;
    async fn proxy_stop(&self, slot: u16) -> AppResult<ProxiesView>;
    async fn proxy_rotate(&self, slot: u16) -> AppResult<ProxiesView>;
    async fn proxy_stop_all(&self) -> AppResult<ProxiesView>;
    async fn proxy_refresh(&self) -> AppResult<()>;                          // refresh_interval() cadence, page active
}
pub struct ServersView { pub rows: Vec<ServerRowView>, pub active_id: Option<String>,
    pub tun_running: bool /*flip clears panel pings*/, pub locked: bool /*op or switch in flight*/ }
pub struct ServerRowView { id, endpoint_tag: u64, name, country: Option<String>, protocol: Option<String>, ping, health_latency: Option<u32>,
    health: vpnte_view::identity::ServerHealth, checked_at: Option<UnixMs> }
// a row reads «Netherlands · Amsterdam» over «работает · 9 мин назад» / «не отвечает · 2 мин назад» /
// «не проверялся», the ping «166 мс» on the right; hover: what the key check sent and how long the
// answer took, and what the ping measured (address of the server outside the tunnel, or the check's
// latency). Rules: panels::rules::{server_lines, age, health_texts, ping_title}, ServerLine::{status,
// ping_text, ping_hover} (p-speed-live).
pub struct ProxiesView { pub rows: Vec<ProxyRowView>, pub choices: Vec<ProxyChoice> }
pub struct ProxyRowView { slot: u16, process_running, ready: bool, health: ProxyHealth, profile_name, country,
    proxy_url: Option<String>, port: Option<u16>, latency_ms: Option<u32>, last_error: Option<Msg>,
    engine: Option<Engine> /* while running; the meta line names it: «:18001 · Xray · 46 мс» */ }
pub enum ProxyHealth { Stopped, Starting, Healthy, Degraded, Rotating, Quarantined, Failed }
pub struct ProxyChoice { id, name, country, protocol, health: ServerHealth, in_proxy: bool, vpn_server: bool }
pub enum Selected { Done, Cancelled }
pub fn Flag(country: String, size: u32 = 14) -> Element;   // round flag coin: the 65 ui.panels.country.* codes
pub mod demo { pub enum DemoScene { Connected, Disconnected, ServersEmpty, Live };
    impl DemoPanels { fn handle(scene) -> (Rc<dyn PanelsApi>, DemoFeed) } }
```
App duties: servers removed from their subscription are left out; `in_proxy` = a running slot uses
the server; every configured slot appears in `proxies().rows`; `select_server` and the proxy actions
publish what they changed through `servers()` / `proxies()` before they return (the panels render only
pushed views; a proxy action's returned view only feeds its toast).

```rust
// mascot — «Пломбик»: the brain is vpnte_view::mascot; this module hosts it and feeds it
pub use vpnte_view::mascot::{MascotEvent, MascotPhase, Perch};
pub struct MascotBus;   // Clone (not Copy), == means the same bus, Default = new(); send(MascotEvent),
                        // phase(MascotPhase), speed_band(f32), session_started(Option<UnixMs>), page_active(bool)
                        // (the four setters are idempotent: only a change is delivered)
pub fn use_mascot_bus_provider() -> MascotBus; // above every sender and the host
pub fn use_mascot_bus() -> MascotBus;          // no provider: a detached bus (events dropped) + a log warning
#[component] pub fn MascotHost(greet_time: Option<Duration>) -> Element;  // the overlay (Dashboard renders it)
```
The dashboard feeds the bus itself (phase, speed band, toasts → notices, proxy actions); the app only
provides the bus at the root when other parts of the window should nudge the mascot too.

## Tray: `tray`

```rust
pub trait TrayApi: 'static {
    fn state(&self) -> watch::Receiver<TrayState>;
    async fn start(&self) -> AppResult<()>;        // «Включить защиту»: connect per settings, owner manual, source tray
    async fn stop(&self) -> AppResult<()>;         // «Выключить защиту»
    async fn check_route(&self) -> AppResult<()>;  // leak check as a registry operation; verdict = a notice
    async fn open_logs(&self) -> AppResult<()>;    // the log folder in Explorer
    async fn quit(&self, mode: QuitMode) -> AppResult<()>; // bounded shutdown cleanup; Ok = exit now,
}                                                  // Err = exit refused (failed Proxy-mode rollback under Restore)
pub enum QuitMode { Restore, SkipRestore /*«Выйти без восстановления»*/ }
pub struct TrayState {
    pub tunnel: TunnelState, pub transition: Option<Transition>, pub degraded: bool,
    pub proxy: ProxyStatus /*Running | ProxyDown | Stopped*/, pub engine_running: bool,
    pub leak: bool /*monitoring's flag*/, pub kill_switch: bool /*WFP engaged*/,
    pub same_exit: bool /*wire5-b1: the page's calm same-exit line (other VPN / the run's proof saw it)*/,
    pub restart: Option<(u32, u32)> /*watchdog attempt (n, max)*/, pub public_ip: Option<String>,
    pub proxy_addr: Option<String> /*host:port, never credentials*/, pub down_bps: u64, pub up_bps: u64,
    pub minimize_to_tray: bool /*setting «Сворачивать в трей»*/,
    pub paused: bool /*ks-a: the kill switch holds a drop: menu «Подключить» / «Продолжить без VPN»*/,
}
pub enum TrayStatus { Protected, SameExit, Leak, Off, Starting, ProxyDown, KillSwitch, Restarting, Stopping, Error, Unknown, Paused }
    // SameExit (wire5-b1): connected, `same_exit`, no leak: amber, «Статус: Выход совпадает с адресом без VPN»,
    // never «Защищено»; a leak still wins
pub struct TrayModel { status, tooltip: Vec<Msg>, tooltip_speed: Option<Msg>, items: Vec<TrayItem>,
    turn_off_always: bool /*Stop reads «Выключить «Всегда»»*/, update: Option<Msg> /*«Доступна версия X»*/ }
    // build(&state, quitting) = build_with(&state, &TrayExtras::default(), quitting)
pub struct TrayExtras { pub always: bool, pub update: Option<String>, pub window_lost: bool,
    pub service_note: Option<Msg> /* p-live2: helper service starting / stopped: status line + tooltip
    while nothing runs (TrayHost reads it from the HelperApi capability) */ }  // p-follow: read by
    // TrayHost from the root Rc<dyn SettingsApi> (kill-switch view: Strict + always_available) and
    // Rc<dyn UpdatesApi> (app.version); p-tails-a: window_lost from the window's crash watch
    // (`launch`, context `WindowLost`): «Показать окно» reads «Открыть окно» (`ui.tray.menu.open`)
pub const UPDATE_MENU_ID: &str = "tray.update";  // the update line (muda insert/remove above «Показать окно»)
pub const ALWAYS_MENU_ID: &str = "tray.turnOffAlways";  // fix-follow: the Stop entry while it turns
    // "Always" off is built again with this id (`tray.stop` = always the disconnect): a click does
    // what the label said when it was drawn
pub enum CloseAction { Hide, Quit }                              // TrayState::close_action(): the «Сворачивать в трей» setting
#[component] pub fn TrayHost(children: Element) -> Element;      // wraps the Shell; provides TrayContext
#[derive(Clone, Copy)] pub struct TrayContext { pub model: Memo<TrayModel>, pub native: Signal<Option<NativeReport>> }
pub fn show_window(desktop: &DesktopContext);   // tray click, «Показать окно», a second launch (pipe `activate`)
pub fn hide_to_tray(desktop: &DesktopContext);  // hides window + WebView2 controller (memory drops, rAF stops; edits applied at once)
#[derive(Clone, Default)] pub struct WindowBell;   // Send + Sync: show() / hide() from any thread
pub fn format_speed(bytes_per_second: u64) -> String;   // 0 -> "0 Kbps", 125 000 -> "1.0 Mbps"
pub struct DemoTray;                            // new(scene), scene(TrayStatus) -> TrayState, update(..), spawn_traffic()
```
`TrayHost` switches the window to hide-on-close and decides each close request without a question
(p-calm, owner 12.11.2026): `Hide` with «Сворачивать в трей» and a tray icon, otherwise `Quit`.
Quit hides the window first, runs `TrayApi::quit`, and closes only on `Ok`; a refused quit brings
the window back with «Повторить» / «Выйти без восстановления». The native tray (Win32 via
tray-icon / muda) is updated at most once a second for the speed lines; tooltip ≤ 127 UTF-16 units.
p-follow: in "Always" the paused menu's second entry reads «Выключить «Всегда»» and calls
`SettingsApi::set_kill_switch_level(Standard)` (as the start page's button; a failure shows the
window); an offered app version adds «Доступна версия X», which opens the window. Both come from
the root's Settings / Updates APIs; without them (demo) the menu is as before.
p-tails-a: while the window is lost after a WebView2 crash (the rebuild limit of 3 per 10 minutes,
or a new window that did not mount within 30 s) the Show entry reads «Открыть окно» (same id
`tray.show`); either label opens a new window: the crash watch takes the click itself (shows the
lost window, then rebuilds at once), and a new window starts with the flag unset.
p-exit-gate: a `WindowBell` among the root's contexts lets any thread show or hide the window
without the VirtualDom (a later launch's `activate` or link, a toast click, the installer's
shutdown): it posts a registered message to the window, whose subclass (installed by `TrayHost`)
answers on the UI thread inside `DispatchMessage`, also while the page is dead or the VirtualDom
waits. An ask rung before the window answers waits for it; a newer ask replaces one not carried out.

## First-run wizard: `wizard`

```rust
pub trait WizardApi: 'static {
    fn state(&self) -> watch::Receiver<WizardState>;
    async fn detect_proxy(&self) -> AppResult<Option<LocalProxy>>;          // Happ / local proxy, no side effects
    async fn check_key(&self, text: String, send_hwid: bool, cancel: CancellationToken) -> AppResult<KeyCheck>; // HWID only after the click
    async fn finish(&self, choices: WizardChoices) -> AppResult<()>;        // service apply/undo order below
    async fn skip(&self, lang: Lang) -> AppResult<()>;
}
pub struct WizardState { pub open: bool, pub current: WizardDefaults }
pub struct WizardDefaults { connection: Connection, routing: Routing, smart_ru: bool /* on for a first run */, kill_switch: KillSwitchLevel, autostart: bool, servers: usize }
pub enum Connection { Key, LocalProxy }   pub enum Routing { Hard, Soft /* default */ }
pub struct LocalProxy { host: String, port: u16, kind: ProxyKind }   pub struct KeyCheck { servers: usize, subscription: bool }
pub struct KeyText(pub String);           // Debug prints `KeyText(..)`: the key never reaches a log
pub struct WizardChoices { lang, connection, routing, smart_ru: bool, key: Option<KeyText>, send_hwid: bool, kill_switch: KillSwitchLevel, autostart: bool }
// p-follow3 (lab F5): a key refused with a `servers::NEEDS_HWID` message offers «Включить HWID и добавить» (the Add
// dialog's button); the click re-checks with `send_hwid`, «Завершить» imports with it; an edit asks again.
#[component] pub fn Wizard() -> Element;  // into Shell { overlays }; a modal shown while state.open
pub use demo::{DemoScene, DemoWizardApi};
```
Both routing modes are offered with either connection (NOADMIN §2). The page sends the selected
routing and preserves the chosen protection level, including a stored `Strict`. The app checks
TUN availability: when Hard is unavailable, the summary indicates Proxy and the app stores Soft
and reports the adjustment. This is not a guarantee of effective protection; that is the
backend's responsibility.
`finish` order (`app/src/api_settings/wizard.rs`): preflight → kill-switch level if changed →
autostart if changed → checked key import in key mode through the normal importer → settings
write (`locale`, `connection_mode`, `routing_mode`, `smart_ru_split`, `first_run_complete = true`).
It is not a transaction across stores. If a step fails, the app attempts to restore autostart,
then the level; imported profiles remain. A failed undo generates an additional notice.
Push `open: false` after `finish` / `skip`; push `open: true` for `SettingsApi::open_wizard`.

## Servers page: `servers`

```rust
pub trait ServersApi: 'static {      // root component ServersPage; use_servers_api() reads the context
    fn state(&self) -> watch::Receiver<ServersView>;                    // store snapshot, pushed on change
    fn expanded_groups(&self) -> Vec<String>;                           // persisted UI state
    async fn save_expanded_groups(&self, ids: Vec<String>) -> AppResult<()>;
    async fn resolve_ips(&self) -> AppResult<()>;                       // single flight; answers via state
    async fn add(&self, input: String, target: AddTarget, device: ClientDevice,
        request: SubscriptionRequest /* a new subscription's HWID switch + header lines */) -> AppResult<ImportReport>;
    async fn remove(&self, id: &str) -> AppResult<()>;                  // soft delete, purged after 30 days
    async fn restore(&self, id: &str) -> AppResult<()>;
    async fn purge(&self, id: &str) -> AppResult<()>;
    async fn select(&self, id: &str) -> AppResult<SelectOutcome>;       // live switch while connected
    async fn cancel_switch(&self) -> AppResult<()>;                     // that select answers Cancelled
    async fn ping_one(&self, id: &str) -> AppResult<Option<u32>>;       // direct, never cached
    async fn ping_many(&self, ids: Vec<String>, results: mpsc::UnboundedSender<(String, Option<u32>)>) -> AppResult<()>;
    async fn verify_country(&self, id: &str) -> AppResult<CountryCheck>;
    async fn copy_key(&self, id: &str) -> AppResult<Duration>;          // returns the clipboard auto-clear time
    async fn save_key(&self, id: &str) -> AppResult<Option<String>>;    // None = Save dialog dismissed
    async fn export_all_keys(&self) -> AppResult<Option<ExportReport>>;
    async fn export_proxy_list(&self) -> AppResult<Option<ExportReport>>;
    async fn start_proxies(&self, ids: Vec<String>) -> AppResult<ProxyStartReport>;
    async fn refresh_group(&self, id: &str) -> AppResult<RefreshOutcome>;
    async fn set_refresh_interval(&self, id: &str, minutes: Option<NonZeroU32>) -> AppResult<()>;
    async fn rename_group(&self, id: &str, name: String) -> AppResult<()>; // trims, caps at 60 chars
    async fn set_send_hwid(&self, id: &str, on: bool) -> AppResult<()>;   // subscription's HWID switch
    async fn set_request_headers(&self, id: &str, lines: String) -> AppResult<Vec<String>>; // replaces all;
                                  // blank = none; answers the names (values never come back)
    async fn delete_group(&self, id: &str, delete_servers: bool) -> AppResult<()>;
    async fn check_group_health(&self, id: &str) -> AppResult<HealthReport>;  // { results: Vec<(id, KeyHealth)>,
                                  // not_checked: u32 /* deferred by the handshake budget / probe not started */ }
                                  // (the Maintenance page's servers check, group by group)
    async fn check_group_health_watched(&self, id: &str, watch: CheckWatch) -> AppResult<HealthReport>;
    async fn check_all_health_watched(&self, watch: CheckWatch) -> AppResult<HealthReport>;
        // a group's «Проверить» / «Проверить работу» (RU-2026 item 6: every server not removed by the user,
        // through itself under each name's budget); p-check-live: each key's stage on `watch.stages` as it
        // happens, results on `watch.results`; `watch.stop` («Отменить») or a dropped call ends the check at
        // once and the call answers what landed (stored like a finished run's); the rest is not checked.
        // p-fix-checklive a1: one check of the servers at a time across the app (one operation resource
        // for the three); a start while another runs answers `app.servers.checkRunning` (the page: a calm
        // info toast; its other check buttons are disabled meanwhile with «Серверы уже проверяются…»)
pub struct CheckWatch { pub results: mpsc::UnboundedSender<(CheckKey, KeyHealth)>,
    pub stages: mpsc::UnboundedSender<(CheckKey, CheckStage)>, pub stop: CancellationToken }
pub struct CheckKey { pub id: String, pub tag: u64 }  // b2: the row and the key probed; the page drops a
                                  // stage / result whose row is gone or holds another key (`ServerView::key_tag`,
                                  // a digest of the key identity, 0 = unreadable) and does not count it
pub enum CheckStage { Queued, Waiting { until: UnixMs }, Starting { engine: Engine },
    Requesting { engine: Engine, engine_ms: u32, since: UnixMs },
    Asked { engine: Engine, engine_ms: u32, asked_ms: u32 } /* b4: the request ended, its time stands */,
    Done(CheckAnswer), NotChecked }
pub enum CheckAnswer { Http { status: u16, ms: u32 }, Stalled { bytes: u64 }, Silent { ms: u32 },
    Failed(KeyHealthReason), Session /* the connected session's own server */ }
// The page: each row's line under its address («в очереди», «следующее соединение с сервером через 41 с»
// counted down each second (the clock read at render) with the app's pacing as its title, each key its
// own turn, «запуск Xray», «sing-box за 840 мс · рукопожатие и тестовый запрос, 3 с», «ответ 200 за
// 312 мс», «сбой рукопожатия» in red, «не проверено»); a strip under the facts (a group's under its head),
// shown from the run's first stage: «Проверено 21 из 23 · 2 ждут очереди к серверу, ещё 41 с · 2 сбоя»
// with «Отменить» (role=status for the totals; the countdown in an aria-live=off span); after a stop
// «Проверка остановлена: 21 из 23», no toast; an ended strip keeps the numbers it ended with
    async fn set_device(&self, id: &str, device: ClientDevice) -> AppResult<()>; // connected server reconnects
    async fn set_engine(&self, id: &str, engine: EnginePref) -> AppResult<()>; // own engine (Auto = setting);
                                  // impossible forced choice = Validation with the engine Msg; reconnects
    async fn set_whitelist_ready(&self, id: &str, on: bool) -> AppResult<()>; // p-net-aware: the user's mark;
                                  // false also forgets what was learned (the badge goes)
    async fn tls_tricks(&self, id: &str) -> AppResult<Option<TricksView>>;  // p-tls-tricks; default body
                                  // Ok(None) = editor hidden (no engine applies them: no TLS over TCP,
                                  // REALITY, QUIC, no SNI; or not offered)
    async fn set_tls_tricks(&self, id: &str, choice: TricksChoice) -> AppResult<()>; // the user's choice
                                  // (over the provider's; its own option follows it again); reconnects
    async fn probe(&self, id: &str) -> AppResult<ProbeReport>;          // passive: no TLS / HTTP to the endpoint
    async fn geo(&self, id: &str) -> AppResult<Option<GeoInfo>>;        // None = lookups off / unknown
    async fn live_check(&self, id: &str, mode: LiveMode, progress: mpsc::UnboundedSender<LiveProgress>) -> AppResult<LiveCheck>;
    async fn live_history(&self, id: &str) -> AppResult<Vec<LiveCheck>>;   // newest first, at most 20
    async fn live_batch(&self, ids: Vec<String>, stop: CancellationToken,  // up to 12 servers; stop = finish
        progress: mpsc::UnboundedSender<BatchProgress>) -> AppResult<BatchResult>; // with receipts so far
    async fn open_url(&self, url: String) -> AppResult<()>;            // http(s) in the user's browser
    // links and QR codes from phones (RU-2026 item 4, package w7-phones)
    fn link_arrivals(&self) -> watch::Receiver<u64>;                   // bumped per link Windows handed over
    fn take_link(&self) -> Option<String>;                             // that link, once (add dialog)
    async fn read_clipboard(&self) -> AppResult<String>;               // on the user's click only
    async fn read_key_file(&self) -> AppResult<Option<String>>;        // .txt .conf .json .yaml .yml; None = dismissed
    async fn scan_qr_file(&self) -> AppResult<Option<String>>;         // keys / links of a picture's QR codes
    async fn scan_qr_screen(&self, captured: oneshot::Sender<()>) -> AppResult<String>;
        // every screen; the page hides its window first and shows it again when `captured` fires
        // (right after the capture, before the decoding); a decode past its budget = app.phones.qr.slow
    async fn key_qr(&self, id: &str) -> AppResult<QrCode>;             // through shareable_profile (hidden: refused)
    async fn link_schemes(&self) -> AppResult<LinkSchemes>;            // who answers each scheme; portable copy?
    async fn set_link_scheme(&self, scheme: String, on: bool) -> AppResult<LinkSchemes>;
    async fn adopt_link_schemes(&self) -> AppResult<LinkSchemes>;      // portable copy: «open links here»
}
pub struct ServersView { loaded: bool, servers: Vec<ServerView>, groups: Vec<GroupView>, active_id, switching_to:
    Option<String>, tunnel_running, tunnel_busy, foreign_vpn, geo_lookup_disabled: bool }
```
Other types (all `pub use`d at `servers::`): `ServerView`, `GroupView`, `GroupSource`, `GroupStatus`,
`OnlineStatus`, `Stealth`, `KeyHealth`, `KeyHealthReason` (`from_code` / `code`; `EngineSetting` =
the neutral `RowSignal::Engine` mark, never "dead"), `EnginePlan { Runs { engine, reason }, Refused(Msg) }`
(`ServerView::engine_plan`, beside `ServerView::engine`: the row's own choice), `CheckVerdict { kind:
VerdictKind, advice: Option<VerdictAdvice>, detail: Msg, advice_detail: Option<Msg>, checked_at }`
(`ServerView::verdict`: the probe-discipline classifier's last word, a quiet mono caption in the row,
signal colour only for `Frozen` / `IpBanned`; the app sends none older than `health`), `HealthReport`,
`Archive`,
`ArchiveReason`, `AddTarget { Auto, Group(id) }`, `ImportReport`, `SkippedLine`, `SelectOutcome`,
`CountryCheck`, `ExportReport`, `ProxyStartReport`, `StartedProxy`, `ProxySkip`, `RefreshOutcome`,
`FetchError`, `ProbeReport`, `AsnInfo`, `LatencyStats`, `OpenPort`, `GeoInfo`; live checks:
`LiveMode`, `Stage`, `ProgressStatus`, `LiveProgress`, `LiveCheck` (+ `DnsDiag`, `Reachability`,
`TlsDiag`, `HttpDiag`, `PortProbe`, `RouteDiag`, `Infrastructure`, `Changes`, `Handshake`, `Egress`,
`PathDiag`, `PmtuDiag`, `MediaDiag`, `Throughput`, `SplitTunnelDiag`, `Finding`, `Severity`, …;
`LiveCheck::deferred` = the rendered note naming the requests the handshake budget left out, a strip
at the top of the receipt and a line under the batch table),
`BatchProgress`, `BatchResult`. Pure helpers: `buckets`, `sort_groups`, `displayed_ping`,
`row_signal`, `unusable`, `stealth_badge`, `relative_time`, `local_stamp`, `device_label`, `DEVICES`,
`engine_name` (product spelling, shared by every page), `fingerprint(&ServerView)` (the uTLS hello a
connect sends: the provider's pin, else the emitters' default — `chrome` for REALITY under sing-box,
never `android` / `ios` under Xray; replaces `default_fingerprint(device)`).
`ServerView::fingerprint_warning: Option<Msg>`: the engine's `engine.xray.warn.fingerprint*` about a
provider-pinned fingerprint (current REALITY servers refuse it, it fails everywhere, Xray does not
know it), shown as a warning strip in the server detail.
Provider facts and controls: `GroupView` carries `support_url` (an `http(s)` link opened
through `open_url` on a click), `announce` (plain text, never linkified), `provider_refresh_hours`,
`send_hwid`, `header_names`, `moved_at` (the provider moved the subscription: a note) and
`settings_hidden` (`hide-settings`); `ServerView::whitelist: Option<WhitelistReady { marked, worked_at }>`
(p-net-aware) is the row's neutral «Белые списки» badge (hover: the user's mark, else when it last
carried data on a whitelisted network) and the «…» entry «Работает в белых списках» / «Снять отметку
«Белые списки»» (`set_whitelist_ready`); the detail's «Фрагментация TLS» select (p-tls-tricks) reads
`TricksView { choice: TricksChoice, default_strong /* stealth or adaptive TLS compat: Default =
Strong */ }` with `TricksChoice::{Default /* the app default, over the provider's too */, Off, Soft
/* records */, Strong /* records + pieces 100-200 B, 10-20 ms */, Custom { record, split:
TricksSplit { len, interval_ms: (u16, u16) } }}` (Custom = the provider's own split, labelled «Как у
провайдера» without numbers: the engines cut differently; a save reads the view back); `ServerView::config_hidden` hides Save / Copy key in the detail
(the backend refuses them too: `servers.hidden.refused`), while protocol, engine, TLS / REALITY and
the protection state stay as they are. `ImportReport::providers: Vec<ProviderLine { name, servers,
error: Option<FetchError> }>` names the Mihomo providers of an import (`FetchError::Refused`: a
provider URL the redirect rules refused, never requested); `ExportReport::hidden` counts servers a
bulk export left out for their provider; `ServerView::config_hidden` also holds for keys that carried
their provider's `hide-settings` into another group. Provider placeholders (p-live-fix):
`ServerView::placeholder` marks a provider notice an older build stored as a server (badge «не
сервер», `present::Unusable::Placeholder`: never selected, pinged, checked or started as a proxy);
`GroupView::provider_said` holds the provider's words of the last placeholder answer
(`facts::refresh_lines`: one line «Провайдер ответил: «…». Серверы оставлены прежними.» instead of
the generic failure, the HWID switch kept); `FetchError::{Placeholder, Encrypted}` (notices instead
of servers; a list only the provider's own app reads). A modal footer wraps and with three or more
actions keeps the first at the left edge (widgets.css; the delete-group dialog is medium). `SubscriptionRequest { send_hwid, headers }` is
the add dialog's request draft: it resets to the new-group defaults after an import and when the
dialog closes (a token header never reaches the next provider). The group toolbar's «Запрос» opens the request dialog (HWID switch,
header names, replace / remove); an empty list without the HWID shows a hint with the switch.
Links and QR codes (w7-phones): `QrCode { size, dark: Vec<bool> }` (row-major modules, no quiet zone;
`path()` = SVG path data; `Debug` prints the size only), `LinkScheme { scheme, owner: SchemeOwner {
Free, Ours, Other(Option<String>), Chosen(String) } }` (`Chosen` = the user's pick in Windows' own
settings: a disabled box with a hint to change it there), `LinkSchemes { list, portable }` (a portable
copy registers links only through the panel's «Открывать ссылки здесь»). Mount `LinkHandoff {}` once
under the shell (the root's overlays): it opens the Servers page for each handed-over link; the page
puts the link into the add dialog with a note and the new-group defaults (no previous provider's
headers, HWID or target group); nothing is imported without «Добавить». While the dialog imports or
reads a source the link waits in the inbox and opens once the dialog is free. The add dialog offers
clipboard / file / QR-picture / QR-on-screen sources; the header's «Ссылки» opens the scheme panel;
the detail shows `KeyQr` unless `config_hidden`.
Demo: `DemoServersApi` with `DemoScene`; `DemoServersApi::offer_link(link)` plays a handed-over link.

App duties: `ServerView.stealth` from `vpnte_profiles::caps`; finding titles / details and skipped-line
reasons are `Msg` keys of the backend's own fragments; `save_key` / `export_*` show the native Save
dialog (Desktop default) and return `Ok(None)` when it is dismissed (an AmneziaWG server's dialog
offers its `.conf` and, when mihomo can carry it, a mihomo YAML entry: the chosen type picks the
format; its row says «Сохранить .conf или YAML»); `copy_key` uses the 60 s
self-clearing secret clipboard; `open_url` must open the browser non-elevated; `live_check` /
`live_batch` abort the probe when their future is dropped (abort-on-drop around `tokio::spawn`) and
then store nothing; pings measured while the tunnel runs are never persisted.

## Settings page: `settings`

```rust
pub trait SettingsApi: 'static {     // root component SettingsPage; a dismissed dialog = ErrorKind::Cancelled (silent)
    fn state(&self) -> watch::Receiver<SettingsState>;           // live draft fields + instant preferences
    fn kill_switch(&self) -> watch::Receiver<KillSwitchView>;    // one channel per section, so a change made
    fn rotation(&self) -> watch::Receiver<RotationView>;         // anywhere (wizard, import, rotation, rule-set
    fn dns(&self) -> watch::Receiver<DnsView>;                   // updater) shows at once
    fn domains(&self) -> watch::Receiver<DomainsView>;
    fn notifications(&self) -> watch::Receiver<NotificationsView>;
    async fn save(&self, patch: SettingsPatch) -> AppResult<SaveReport>;   // changed fields only + side effects
    async fn set_language(&self, lang: Lang) -> AppResult<()>;             // the page already switched LANG
    async fn set_theme(&self, id: String) -> AppResult<()>;                // must also write theme::THEME
    async fn set_autostart(&self, on: bool) -> AppResult<bool>;            // state read back from Windows
    async fn set_location_privacy(&self, on: bool) -> AppResult<LocationOutcome>;
    async fn apply_browser_protection(&self) -> AppResult<BrowserView>;
    async fn rollback_browser_protection(&self) -> AppResult<BrowserView>;
    async fn retry_adaptive(&self) -> AppResult<bool>;                     // false = no session to re-check
    async fn reset_adaptive_learning(&self) -> AppResult<()>;
    async fn refresh_rule_sets(&self) -> AppResult<()>;                    // with the SAVED settings, never the draft
    async fn open_wizard(&self) -> AppResult<()>;                          // push WizardState { open: true }
    async fn open_logs_folder(&self) -> AppResult<()>;
    async fn export_diagnostics(&self) -> AppResult<DiagnosticsExport>;    // Save dialog + ZIP, single flight
    async fn clear_captures(&self) -> AppResult<()>;
    async fn set_kill_switch_level(&self, level: KillSwitchLevel) -> AppResult<()>; // apply, verify, persist
    async fn add_exception(&self, kind: ExceptionKind, value: String, label: String) -> AppResult<()>;
    async fn remove_exception(&self, id: String) -> AppResult<()>;
    async fn pick_app(&self) -> AppResult<Option<PickedApp>>;              // Open dialog for an .exe
    async fn set_launch(&self, choice: LaunchChoice) -> AppResult<()>;  // connect at launch (instant)
    async fn set_rotation(&self, patch: RotationPatch) -> AppResult<()>;
    async fn set_rotation_profile(&self, id: String, included: bool) -> AppResult<()>;
    async fn rotate_now(&self) -> AppResult<RotationOutcome>;
    async fn validate_dns(&self, address: String) -> AppResult<DnsKind>;
    async fn create_dns(&self, name: String, address: String) -> AppResult<()>;
    async fn delete_dns(&self, id: String) -> AppResult<()>;
    async fn select_dns(&self, id: Option<String>) -> AppResult<()>;      // None = automatic
    async fn add_domain_rule(&self, pattern: String, action: DomainAction) -> AppResult<()>;
    async fn update_domain_rule(&self, id: String, pattern: String, action: DomainAction) -> AppResult<()>;
    async fn delete_domain_rule(&self, id: String) -> AppResult<()>;
    async fn reorder_domain_rules(&self, ids: Vec<String>) -> AppResult<()>; // full new order
    async fn pick_domain_list(&self) -> AppResult<Option<DomainImportPreview>>;
    async fn import_domain_list(&self, action: DomainAction) -> AppResult<DomainImportReport>;
    async fn discard_domain_list(&self);
    async fn set_notification(&self, change: NotificationChange) -> AppResult<()>;
    async fn check_os_notifications(&self) -> AppResult<()>;               // result is pushed
    async fn reset_os_notification_block(&self) -> AppResult<ResetReport>;
    async fn open_windows_notification_settings(&self) -> AppResult<()>;
    async fn export_config(&self, mode: ExportMode) -> AppResult<()>;      // WithSecrets: consent dialog first
    async fn pick_config_import(&self) -> AppResult<Option<ImportPreview>>;
    async fn apply_config_import(&self, id: u64, sections: Vec<ConfigSection>, mode: ImportMode) -> AppResult<()>;
    fn discard_config_import(&self, id: u64);
}
pub struct SettingsState { settings: SettingsView, locale: Option<Lang>, active_theme_id: String,
    themes: Vec<ThemeChoice>, autostart, location_privacy, proxy_credentials_saved, capture_consent_given: bool,
    capture_used_bytes: Option<u64>, connected, direct_session: bool, adaptive: AdaptiveView,
    rule_sets: RuleSetView, browser: BrowserView, diagnostics_export_running: bool }
    // p-noadmin-ui: whether Tunnel mode, the WFP kill switch, browser policies and capture run
    // here is the capability view (`helper`), not a field of this state; «Установить
    // службу-помощник» is `HelperApi::install_service` (was `SettingsApi::install_service`)
```
`SettingsView` (live values) and `SettingsPatch` (one `Option` per field, `apply_to`) are generated
from one field list: `connection_mode, routing_mode, soft_git, soft_gradle, soft_studio,
proxy_bypass /* «Не через прокси», one entry per line; the app validates on save */,
proxy_bypass_auto /* add the routing's certain-direct sites */, proxy_engine,
leak_protection, public_wifi_compatibility, auto_restart_on_crash, stealth_mode, adaptive_bypass,
disable_geo_lookup, smart_ru_split, smart_ru_maps_direct, smart_ru_auto_update, minimize_to_tray,
autopilot, domain_enrichment, advanced_mode, proxy_override, proxy_type, bootstrap_route_mode,
check_interval_ms, adaptive_bypass_server_fallback, deep_inspection, deep_inspection_max_mb,
capture_quota_mb`. `SettingsDraft` holds the page's unsaved edits. Section views: `KillSwitchView`
(ks-a: `level`, `status`, `exceptions` (`broad` = an inline hint), `firewall_blocks_outbound` /
`hyperv_unfiltered` (lines in a closed Details panel), `always_available` ("Always" disabled with
«Нужна служба-помощник» when false, or under the panel's helper line while the service is missing,
p-noadmin-ui; a stored "Always" stays shown)),
`RotationView` (+ `RotationPatch`, `RotationOutcome`), `SettingsState::launch` = `LaunchView
{ effective: LaunchChoice /* Off, LastUsed, LowestDelay, Random (provider) */, source: LaunchSource
/* Default, User, Provider */, server_mode }` («Поведение»; the segments show only the user's own
choice, so a click on «Нет» always stores an explicit Off), `DnsView`, `DomainsView` (rows carry
`overrides: Option<SmartRoute>`: Smart RU's own route where the user's rule sends the site the other
way; the row says so in one line) (+ import preview /
report), `NotificationsView` (+ `NotificationChange`, `NotifyEvent`, `NotifyMethod`), config
transfer `ExportMode`, `ImportMode`, `ConfigSection`, `ImportPreview`. Each successful file pick
returns a fresh `ImportPreview.id: u64`, even for the same file. Dismissing a picker leaves the
old preview intact. Apply consumes that id once, even on failure or cancellation. A stale or
expired (10 min) id returns `Conflict` without taking a newer file. Cancel and unmount discard
only their own id synchronously; discarding a stale id is a no-op. Ranges: `CHECK_INTERVAL_SECS`,
`CAPTURE_MAX_MB`, `CAPTURE_QUOTA_MB`, `ROTATION_INTERVAL_MIN`. Demo: `settings::demo::DemoSettingsApi`.

App duties: feed the Shell's `advanced` signal from the saved `advanced_mode`; `smart_ru_auto_update`
ON = `{mode: managed, auto_update: true, use_proxy: true, 24 h}`, OFF = `{bundled, false, true, 24 h}`;
`check_interval_ms` 5 000..300 000; `leak_protection`, the Soft targets and `capture_quota_mb` live
outside core `Settings`.

## Logs page: `logs` («Журнал», p-logs)

Tabs «События» (default), «Подключения», «Технический»; the tab and every filter are remembered
across visits (`PageState` in a global signal; the page stays active-only). Each tab has one
«Очистить» with a one-line confirmation naming exactly what goes. «Сохранить для поддержки» in the
header calls `MaintenanceApi::export_diagnostics` from context (hidden without one).
```rust
pub trait LogsApi: 'static {         // root component LogsPage
    fn snapshot(&self) -> watch::Receiver<LogsSnapshot>;          // history + events, pushed on change
    async fn reload_history(&self) -> AppResult<()>;             // after a failed read; result via snapshot
    async fn export_history(&self, format: ExportFormat, file_name: String) -> AppResult<String>; // WHOLE history
    async fn clear_events(&self) -> AppResult<()>;               // the event journal only
    async fn clear_history(&self) -> AppResult<()>;              // the connection history only
    async fn clear_technical(&self) -> AppResult<ArtifactReport>; // app + engine logs of the user's folder
    async fn read_log(&self, source: LogSource) -> AppResult<LogTail>;  // App | SingBox | Xray | Service
    async fn open_log_folder(&self, source: LogSource) -> AppResult<()>; // the folder of what is shown
    async fn copy_text(&self, text: String) -> AppResult<()>;
}
pub struct LogsSnapshot { pub history: Load<Arc<[SessionRow]>>, pub events: Load<Arc<[EventRow]>> }
pub struct EventRow { pub id: u64, pub at: UnixMs, pub topic: Topic, pub level: EventLevel, pub title: Text,
    pub body: Option<Text>, pub session: Option<SessionFacts> }
pub enum Topic { Connection, Protection, Automation, Update, Other }   pub enum EventLevel { Ok, Info, Warn, Error }
pub struct SessionFacts { pub profile: String, pub mode: Mode, pub duration_ms: Option<u64>, pub bytes_down: u64,
    pub bytes_up: u64, pub engine: Option<Engine>, pub outcome: Option<OutcomeKind> }
pub enum EventFilter { All, Connections, Protection, Automation, Updates, Errors }  pub struct EventQuery { filter, text }
pub fn shown_events(rows, &EventQuery, tr) -> (Vec<&EventRow> /*newest first, ≤ EVENTS_SHOWN = 500*/, bool /*more*/);
pub enum Day { Today, Yesterday, On(Date) }   pub fn by_day(rows, now, tz) -> Vec<(Day, Vec<&EventRow>)>;
pub fn line_text(&EventRow, tr) -> String;    pub fn facts(&SessionFacts, tr, bytes) -> Vec<String>;
pub fn event_text(&EventRow, tz, tr, bytes) -> String;          // «Скопировать»
pub struct LogTail { pub lines: Vec<TailLine { offset: u64, text: String, slot: Option<XraySlot> }>, pub exists: bool,
    pub truncated: bool,  // Xray: both slots' logs merged by time, each line tagged «слот A/B» (p-lab12)
    pub note: TailNote }   // None | ProxySession | TunnelSession | ServiceSession | ServiceLines | NoService
                           // | ServiceStarting | ServiceStopped (the helper's own pause line) | OldService
pub fn journal(source, &LogTail, LevelFilter, search: &str, tz) -> Vec<JournalLine>; // newest first, ≤ TAIL_LINES = 2000
pub enum XraySlot { A, B }  // .letter(); slot B's row keys carry SLOT_B_KEY (1 << 63)
pub struct JournalLine { pub key: u64 /*offset*/, pub slot: Option<XraySlot>, pub time, pub level, pub scope, pub text,
    pub fields: Vec<(String, String)> /*target, JSON fields, corr: shown on expand*/ }
pub enum Tab { Events, Connections, Technical }  pub struct PageState { tab, events, filters, period, sort, tech }
```
Types kept from ui-logs: `SessionRow`, `Outcome`, `Text`, `Evidence` / `EvidenceKey` / `EvidenceValue`,
`DisconnectReason`, `Mode`, `ExportFormat`, `ArtifactReport` (now the technical clear's report, summed by
`ClearSummary::of`), the history rules (`Filters`, `Query`, `Period`, `SortState`, `Stats`, `split`, `stats`,
`sort_rows`), the line parsers (`parse_line`, `LineLevel`, `LevelFilter`), the formats. Demo:
`logs::demo::DemoLogs` (scenes `full`, `empty`, `loading`, `failed`, `service`, `partial`, `stopped`;
`demo::events`).

App duties: `snapshot` from the event journal (`svc_journal`) and the history store; the engine logs
of the session that runs (or ran last) wherever it ran: Proxy mode and a Tunnel in an elevated app read
the user's logs folder, a Tunnel session through the helper service its `%ProgramData%` logs folder;
`Service` = the service's own lines for this Windows user over its pipe (`Request::ServiceLog`, first
frame), `NoService` / `OldService` when there are none to get, `ServiceStarting` / `ServiceStopped` for an
installed service whose pipe did not open while the SCM reports it starting / stopped (p-follow3).

## Tools: `availability`, `speedtest`

```rust
pub trait AvailabilityApi: 'static {     // root component AvailabilityPage
    fn state(&self) -> watch::Receiver<AvailabilityState>;   // { tunnel_running, history: Vec<UrlCheck>, history_error: Option<Msg> }
    async fn check_url(&self, input: String, cancel: CancellationToken) -> AppResult<UrlCheck>; // normalises
    async fn routing_test(&self, cancel: CancellationToken) -> AppResult<RoutingReport>;        // + saves first
    async fn clear_history(&self) -> AppResult<()>;
}
pub trait SpeedTestApi: 'static {       // root component SpeedTestPage
    fn state(&self) -> watch::Receiver<SpeedTestState>;      // { path, profile, hold: Option<Msg>, history: Vec<SpeedResult>, history_error }
    async fn run(&self, progress: watch::Sender<SpeedProgress>, cancel: CancellationToken) -> AppResult<SpeedResult>;
}   // over the session's path (no session: the line itself); session or path changed mid-run =
    // Conflict; a held state (`hold`: a connect, a pause, a closed kill switch) = Conflict with that
    // line, and the page keeps Start off with it as the reason; result saved before returning
pub enum SpeedPath { Tunnel, Proxy, Direct, OtherVpn }   // said before the run (`next_run`) and in the result; ours()
pub struct SpeedProgress { percent, phase, path, server: Option<String>,
    latency: Option<LiveLatency { ms, jitter_ms: Option<u32>, samples }>,
    live: Option<LiveTransfer { mbps, bytes, streams, elapsed_ms }>, download_mbps: Option<f64>,
    slot_at: Option<UnixMs> }   // a wait for the next connection to the VPN server, counted down; Clone
pub struct SpeedResult { .., jitter_ms /* None below 2 samples */, latency_samples, upload_server,
    profile_used: Option<String>, path, download_streams, upload_streams,
    download_estimate, upload_estimate /* «≈»: the byte cap came before the rate settled */,
    data_bytes, connections, egress, plain_http }
```
Types: `UrlCheck`, `UrlVerdict`, `PathReport` (+ `DnsStage`, `TcpStage`, `TlsStage`, `HttpStage`,
`PathSource`), `GeoInfo`, `RoutingReport`, `RoutingVerdict`; `SpeedResult`, `SpeedProgress`,
`SpeedPhase`, `Egress { Changed, Direct, NotChecked }`. Pure helpers take the language explicitly:
`format_age(Lang, now, then)`, `stage_rows(Lang, &PathReport)`, `format_date_time(Lang, ts, &TimeZone)`,
`verdict_look`, `routing_look`, `path_status`, `egress_look`, `phase_key`, `fmt_mbps`; the speed
page's `path_keys`, `next_run`, `live_line(Lang, &SpeedProgress, now)`, `result_line`,
`method_line`, `figure(mbps, estimate)` (p-speed-live, p-fix-speedlive). An unusable
link is `ErrorKind::Validation`. Demos: `availability::demo::DemoAvailability`,
`speedtest::demo::DemoSpeedTest`. No backend package has a native STUN / UDP egress probe yet.

## Lists: `schedule`, `split_tunnel`, `traffic_history`

```rust
pub trait ScheduleApi: 'static {        // root component SchedulePage
    fn state(&self) -> watch::Receiver<ScheduleSnapshot>; // { schedules: Load<Vec<ScheduleEntry>>, next: Option<NextEvent>, servers: Vec<ServerChoice> }
    async fn reload(&self) -> AppResult<()>;
    async fn create(&self, input: ScheduleInput) -> AppResult<String>; // stable id for follow-up edits
    async fn update(&self, id: String, input: ScheduleInput) -> AppResult<()>;   // replaces every field
    async fn set_enabled(&self, id: String, enabled: bool) -> AppResult<()>;
    async fn delete(&self, id: String) -> AppResult<()>;                         // unknown id is not an error
}
pub trait SplitTunnelApi: 'static {     // root component SplitTunnelPage (Page::Apps)
    fn state(&self) -> watch::Receiver<SplitSnapshot>;    // { apps: Load<Vec<SplitApp>>, offers: Vec<RoutingOffer>,
        // scope: AppScope, pending: bool /* a session runs with the other scope */, proxy: bool /* Proxy mode:
        // the hints name programs that use the system proxy */, older_service: bool /* Tunnel mode via a
        // service too old for the scope */ }; first empty read runs discovery
    async fn reload(&self) -> AppResult<()>;
    async fn refresh(&self) -> AppResult<usize>;          // rescan; returns how many new apps were found
    async fn add_app(&self) -> AppResult<Option<SplitApp>>;          // Open dialog (.exe); None = dismissed
    async fn add_process(&self, name: String) -> AppResult<SplitApp>; // bare process name, normalised by the service
    async fn set_rule(&self, id: String, rule: AppRule) -> AppResult<()>;
    async fn set_scope(&self, scope: AppScope) -> AppResult<()>; // AppScope { All, OnlyListed }: the switch
        // «Только выбранные приложения» at the top (hint: scope_hint_key); applies from the next connection
    async fn remove(&self, id: String) -> AppResult<()>;  // a later rescan does not bring it back
    async fn preview_routing(&self, source: RoutingSource) -> AppResult<RoutingPreview>; // Happ routing; changes nothing
    async fn import_routing(&self, token: u64) -> AppResult<RoutingImported>; // exactly that preview; stale token = Conflict
}
pub trait TrafficHistoryApi: 'static {  // root component TrafficHistoryPage (active-only)
    fn state(&self) -> watch::Receiver<TrafficSnapshot>;  // { domains: Load<Arc<[DomainRow]>>, tunnel_up: bool }
    async fn reload(&self) -> AppResult<()>;              // a failure keeps the published list
    async fn clear(&self) -> AppResult<()>;
    async fn open_site(&self, url: String) -> AppResult<()>;  // always https://<domain>, default browser
}
```
Types: `ScheduleEntry`, `ScheduleInput` (both with `capture: Capture` {Proxy, Tun} and `upstream:
Upstream` {Server, LocalProxy}: NOADMIN §2 keeps the two apart; `Upstream::uses_profile`),
`Capture::available(tun_available)` (p-noadmin-ui: `tun_available` = the capability view's
`tunnel.works()`, live; false for a TUN schedule while the helper service is missing in an
unelevated app: the card, the next-event strip and the editor mark it unavailable, the editor
with `helper::InstallService`), `HhMm`
(minutes; strict `H:MM` / `HH:MM`),
`NextEvent` (with its schedule's `capture`), `NextAction`, `ServerChoice`, form rules `ScheduleForm`, `FormProblem`, `time_until`,
`local_hhmm`; `SplitApp`, `AppKind`, `AppRule`, `display_path`, `matches`; Happ routing panel
(p-provider-routing): `RoutingSource` {Pasted(text), Subscription(group_id)}, `RoutingOffer`
{group_id, group (rendered name), profile}, `RoutingPreview` {token, name, off, add: Vec<PreviewRule>
{pattern, route}, smart_ru: Option<SmartRuStep {turn_on, from}>, covered / skipped: Vec<PreviewEntry
{text, route, note: EntryNote}>, kept: Vec<Kept>} with `changes()`, `RouteKind` {Vpn, Direct, Block},
`EntryNote` (Local, Present, YourRule(route), Repeated, NotShipped, IpRule, Regexp, Invalid,
RussianSites; `key()`), `Kept` (RestDirect, Dns, DnsHosts, FakeDns; `msg()`), `RoutingImported`
{added, over_limit, smart_ru_on}; `DomainRow`, `SiteInfo`,
`Moment`, `by_day`, `filter`, `totals`, `MAX_RENDERED`, `COALESCE` (500 ms: the Traffic page takes
a change at once and later ones at the end of the window, the pace of the app's feed). Demos: `DemoSchedule`, `DemoSplitTunnel`,
`DemoTrafficHistory` (each in its module's `demo`). App duties: schedule `days` are 0 = Sunday,
`NextEvent.name` = the entry's name; split-tunnel icons are optional base64 PNGs; traffic
`connections` → `count`, enrichment → `SiteInfo`, `tunnel_up` from the lifecycle.

## Repair page: `maintenance` (advanced mode only)

```rust
pub trait MaintenanceApi: 'static {     // root component MaintenancePage
    fn state(&self) -> watch::Receiver<MaintenanceState>;
    async fn system_report(&self, cancel: CancellationToken) -> AppResult<SystemReport>;
    async fn verify_protection(&self) -> AppResult<ProtectionView>;   // read back from Windows, also published
    async fn repair(&self) -> AppResult<RepairView>;                 // refused unless the tunnel is idle; own task
    async fn leak_self_test(&self, cancel: CancellationToken) -> AppResult<LeakTestView>;
    async fn routing_self_test(&self, cancel: CancellationToken) -> AppResult<RouteTestView>;
    async fn check_network(&self, cancel: CancellationToken) -> AppResult<NetCheckView>;  // also published
    async fn export_diagnostics(&self, cancel: CancellationToken) -> AppResult<Option<ExportDone>>; // None = dismissed
    async fn restart_capture(&self) -> AppResult<CaptureView>;
    async fn open_snapshots_folder(&self) -> AppResult<()>;
    async fn delete_legacy_data(&self) -> AppResult<()>;              // %APPDATA%\vpn-tunnel-enforcer
    async fn retry_secrets_import(&self) -> AppResult<SecretsImport>;
    async fn set_aside_corrupt(&self, id: String) -> AppResult<()>;   // <name>.corrupt-<unix>.json, start empty
}
pub struct MaintenanceState { tunnel: TunnelPhase, revision: u64, protection: Option<ProtectionView>, repair: RepairView,
    capture: CaptureView, fault: Option<FaultView>, export: ExportView, legacy: LegacyView,
    network: NetworkView /* { running, last: Option<NetCheckView> } */ }
pub struct RepairView { running: bool, stopped: Option<Msg>, steps: Vec<(RepairStep, StepState)>,
    evidence: Option<Arc<RepairEvidence>> }
pub struct RepairEvidence { before: HealthSample, after: Result<HealthSample, Msg> }
pub struct HealthSample { report: SystemReport, protection: ProtectionView }
pub struct NetCheckView { at, via_session: bool, verdict: Verdict /* the result's colour */,
    steps: Vec<NetStepView>, modes: Vec<vpnte_view::netmode::NetMode>, headline: Msg, advice: Vec<Msg> }
pub struct NetStepView { kind: NetStepKind /* Dns Tcp Tls Bytes Udp Servers DnsCapture */, verdict: Verdict, detail: Msg }
```
«Режим сети» (RU audit items 9, 11, 6): the panel shows `state.network` (the backend also runs the
check at start and after a network change, and clears `last` when the network changes) with the
button «Проверить сеть», and «Проверить все серверы» (only where a `ServersApi` context exists):
`ServersApi::check_group_health` over every group in turn, summed; a group whose check failed
(engine missing, another check of the group, every key postponed) is counted with the first reason
(`ui.maintenance.network.servers.failed`), only an empty or vanished group is skipped. The
result's colour is `NetCheckView::verdict` (`Ok` only for a clean pass; no internet = `Fail`,
nothing proven = `NotChecked`). The start page's quiet network
strip (`dashboard::netmode`) reads the same `state.network.last.modes` through the
`MaintenanceApi` context (absent in demos: no strip) and names `vpnte_view::netmode::net_banner`;
on a whitelist it adds one line, `ui.dashboard.netmodeWhitelist` (servers marked «Белые списки» are
tried first).
Types: `SystemReport` / `DiagItem` / `DiagCategory`, `ProtectionView` (+ `KillSwitchState`,
`FirewallBlock`, `FwProfile`, `ProtectionTest`), `RepairStep` (`ALL`, run in order, each independent),
`StepOutcome` (`done` / `failed(msg)` / `blocked(msg)`), `StepState`, `RepairView`, `LeakTestView`
(+ `LeakVerdict`, `AdapterProbe`, `ProbeReach`), `RouteTestView` / `RouteVerdict`, `CaptureView` (`available:
false` disables «restart» up front, the first warning says why),
`EtwView`, `Counted`, `FaultView`, `ExportView`, `ExportDone`, `LegacyView` (+ `LegacyDir`,
`CorruptStore`), `SecretsImport`, `rules::Outcome` (`vpnte_ui::maintenance::Outcome`). Demo:
`maintenance::demo::DemoMaintenanceApi` (scenes `default`, `off`, `problems`, `leak`, `inconclusive`).

App duties: `system_report` = the probes system report mapped to `DiagItem`; `verify_protection` =
the protection `status()` read-back (filters, BFE, `INetFwPolicy2` profiles); `repair` =
an independent task that measures before and after guarded work on our idle filters, confirmed legacy
leftovers, orphaned engine images and damaged managed Smart RU lists. A failure maps to
`StepOutcome::failed(msg)`, a refusal to `blocked(msg)`. A standard client only checks legacy
settings through the service. `StepState::Unverified(msg)` prevents a successful verdict, unlike
an intentionally disabled Smart RU step. Only `Ok` draws a checkmark. The comparison uses `(category, id)`, not
labels or position. Missing or duplicate observations are not proof of a fix. A new network, session
or relevant configuration revision retires old readings from the current badge. Technical detail
stays available in the expanded report. `export_diagnostics` = Save dialog («Сохранить диагностику», Desktop,
`vpn-tunnel-enforcer-diagnostics-<ISO with ':' and '.' as '-'>.zip`) + the forensics export with progress
in `state.export`, plus (p-noadmin-ui, `vpnte-app` `api_maintenance::extras`) the event journal
`events.1.jsonl` / `events.jsonl` and, while the helper service is installed, this user's
service lines `service-log.txt`, scrubbed like the archive's logs; capture fields from forensics `CaptureStatus` (`status_unavailable` when the read
fails); legacy fields from the storage import receipt.

## How the app implements an `XxxApi`

```rust
struct ServersBackend { state: Arc<watch::Sender<ServersView>>, svc: Arc<…> /* backend handles */ }

#[async_trait::async_trait(?Send)]
impl ServersApi for ServersBackend {
    fn state(&self) -> watch::Receiver<ServersView> { self.state.subscribe() }
    async fn remove(&self, id: &str) -> AppResult<()> {
        let (svc, tx, id) = (self.svc.clone(), self.state.clone(), id.to_owned());
        // the mutation finishes even if the page drops this future
        tokio::spawn(async move {
            svc.archive(&id).await?;
            tx.send_replace(project(&svc).await);   // publish before answering
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(AppError::new(ErrorKind::Internal)))
    }
    // … long-running probes take the CancellationToken / abort on drop instead
}
// at start: Box::new(Rc::new(ServersBackend { … }) as Rc<dyn ServersApi>) into launch()'s contexts
```
A store change made anywhere (another page, automation, the tray) is projected into the snapshot
and sent on the `watch` channel; pages never poll. Each demo implementation (`<module>::demo`) is a
complete, runnable reference for the expected behaviour of its trait.

## i18n keys, messages and events the app must handle

- Register the catalog once before `launch` (see Startup). Every `Msg` a trait returns (errors,
  headlines, findings, reasons, warnings) is rendered with `lang::tr` / `tr_now`; its key must exist
  in a registered layer, in ru and en. The UI's own keys live in `vpnte_ui::LOCALES` under `ui.*` or a
  section of the old app's catalog (`sidebar`, `settings`, `logs`, `schedule`, `splitTunneling`,
  `trafficHistory`, `common`); `test_locales` keeps every fragment valid, paired and placeholder-equal.
- Canonical error texts are `errors.*` of `vpnte-base` (`AppError::user_msg()`); a cancelled action
  (`ErrorKind::Cancelled`, a dismissed dialog) is never shown.
- Language and theme: `SettingsApi::set_language` persists, the page has already written `lang::LANG`;
  `SettingsApi::set_theme` must write `theme::THEME`. Startup values go into `LaunchOptions`.
- Advanced mode: the Shell's `advanced` signal must follow the saved `advanced_mode` (Maintenance).
- Second instance / single-instance pipe `activate`: call `tray::show_window(&desktop)`.
- Window close: `TrayHost` owns it (hide-to-tray / quit flow); the app's own shutdown runs
  inside `TrayApi::quit`.
- Wizard: open it by pushing `WizardState { open: true, .. }` (first run, `SettingsApi::open_wizard`),
  close it by pushing `open: false` after `finish` / `skip`.
- Tray state, dashboard snapshot, panel traffic: pushed by the backend (traffic once a second while
  the engine runs); the UI never polls the backend except the journal tail (every 5 s while Logs is
  visible), the panel's proxy refresh (`refresh_interval`, while the start page is active) and explicit
  user actions.

## Elevation

Nothing in this crate needs elevation, and it never asks for it: the app runs as the user (manifest
`asInvoker`, no UAC). Privileged work is the backend's, run by the helper service `vpnte-service` or
in-process when the process happens to be elevated (development, CI). UI calls that can reach it:
`DashboardApi::connect`, `TrayApi::start`, `WizardApi::finish` (TUN capture),
`DashboardApi::{recheck_firewall, release_kill_switch}`, `SettingsApi::set_kill_switch_level`,
`MaintenanceApi::{verify_protection, repair}` (WFP kill switch / leak protection),
`SettingsApi::{apply_browser_protection, rollback_browser_protection}` (browser policies),
`MaintenanceApi::restart_capture` (packet capture / ETW). Without the service and without elevation
they return `ErrorKind::Permission`; the pages show its `errors.permission` text (diagnostics exports
add folder advice) and never report the action as done. `--no-elevate` means nothing. Only an
elevated development run needs `launch::scrub_webview2_env()` first and a WebView2 `data_dir` of its
own.
Since p-noadmin-ui the pages say it before the click (the capability view below); the
`Permission` answer stays the backstop.

## Helper service capability: `helper` (p-noadmin-ui)

```rust
pub trait HelperApi: 'static {      // context Rc<dyn HelperApi>; absent (demos, other tests): nothing shown
    fn capability(&self) -> watch::Receiver<Capability>;  // pushed at start, after an install, when the
                                                          // service's protocol becomes known
    async fn install_service(&self) -> AppResult<bool>;   // Windows' one prompt; Ok(false) = declined
}
pub struct Capability { service: Service, elevated: bool, tunnel, kill_switch, policies, capture: Ability }
pub enum Service { Missing, Installed, Older, Starting, Stopped, Outdated }  // Older: one protocol back,
    // carries everything as it is (no line; the app-scope `Lack` went with protocol 3, p-fix-review8)
impl Service { pub const fn pause_key(&self) -> Option<&'static str> }  // p-live2: Starting / Stopped ->
    // `ui.helper.{starting,stopped}`: HelperLine (a feature the service carries), TunnelStrip, the tray;
    // Outdated (wire5-a1: it refused the app's Hello) -> `ui.helper.outdated`
impl Service { pub const fn needs_update(&self) -> bool }   // Outdated: «Обновить службу-помощник» offered
pub enum Ability { Service, InProcess, NeedsService, NotInVersion }   // works() = Service | InProcess
pub enum Feature { Tunnel, KillSwitch, Policies, Capture }            // Capability::ability(feature)
pub fn use_capability() -> Option<Capability>;          // live; None without a HelperApi in context
#[component] pub fn HelperLine(feature: Feature) -> Element;   // the one calm line where a control lives
#[component] pub fn InstallService(update: bool /*default false*/) -> Element; // «Установить службу-помощник»
    // (`update`: «Обновить службу-помощник», the same install_service) + its error
#[component] pub fn TunnelStrip(tunnel_mode: bool) -> Element; // start page: saved Tunnel mode, no service
```
`HelperLine`: nothing while the feature works; `NeedsService`: «… работает через
службу-помощник.» with «Установить службу-помощник»; `NotInVersion`: «В этой версии недоступно.»
(no install: installing does not help). Muted text, no colour of its own, no dialog (`assets/css/pages/helper.css`). Used by
Settings (Подключение, Kill switch: «Всегда» needs no note of its own and the exceptions are
read-only without WFP; browser policies: no buttons where nothing can write them; capture greyed
out), the wizard (routing step; the summary shows what «Завершить» saves: Proxy while Tunnel mode
waits), Maintenance (protection block; repair steps say up front what keeps them from running;
`KillSwitchState::ProxyOnly` = no filters of ours, not a failure), the Schedule editor and the
start page (`dashboard::banners`). Demo: `helper::demo::{DemoHelper, HelperScene, split_scene}`:
`demo_settings`, `demo_maintenance`, `demo_wizard`, `demo_dashboard` and `demo_lists` take
`--scene <page scene>+installed|+missing|+older|+elevated` (default installed).

## Demo binaries

`cargo run -p vpnte-ui --bin demo_<name> -- [--theme light|dark|system] [--lang ru|en] [--size WxH]
[--scene <name>] [--page <id>]`: `demo_frame`, `demo_shell`, `demo_panels`, `demo_mascot`, `demo_widgets`,
`demo_dashboard`, `demo_tray`, `demo_servers`, `demo_settings`, `demo_logs`, `demo_tools`, `demo_lists`,
`demo_maintenance`, `demo_wizard`. Each shows its package over the module's demo API (the page demos
inside the real `Shell`); WebView2 data goes to `%TEMP%\vpnte-webview2\<binary>`.

## Footprint

Measured 2026-11-13 on the real app (debug build of `vpn-tunnel-enforcer.exe`, unelevated, throw-away
`VPNTE_DATA_DIR` / `VPNTE_LEGACY_DIR`, never connected, start page; WebView2 157.0.4341.46, 16 logical
CPUs). Sums over the exe and its 6 `msedgewebview2.exe` processes after 20 s (+15 s after hiding);
CPU over the next 60 s, in % of one core. Script: `.tmp/uiperf/measure.ps1`.

| State | Private working set | Private commit | CPU |
|---|---|---|---|
| Window open, idle | 146-150 MB (exe 13 MB) | 261-268 MB | 11-13 % |
| Hidden to the tray | 41-42 MB | 234 MB | 0.5-0.7 % |
| Started in the tray (`--autostart`), before `start_hidden` hid the controller | 147-149 MB | 263-267 MB | 12 % |
| Started in the tray, now | 48 MB | 144 MB | 1.5 % |

The open window's CPU is the start page's infinite CSS animations (pausing them while the window is
visible is an owner decision, not taken). Live feeds reach the page at most twice a second
(`vpnte-app` `api_dashboard::pace`). Not measured: a connected session with traffic, a release build,
GPU memory.

## Not implemented / known gaps

- Snap Layouts flyout on the HTML maximise button; DWM caption colours (frameless window by design).
- A shutdown overlay: app work (the Shell has the `overlays` slot). WebView `error` /
  `unhandledrejection` reach the app log (`webview_errors`, p-tails-a) from the first render on;
  an error before it (while the page loads) is not seen.
- A WebView2 crash rebuilds the window (Startup), but the tray icon is the new VirtualDom's: it is
  replaced (same menu, same state) when the new window mounts, and page-local state (an open
  dialog, a typed draft, toasts on screen) starts fresh. After a dead browser the old VirtualDom
  stops until the new window mounts (its tray menu shows the window, its actions wait). A lost
  window (rebuild limit, or no mount in 30 s) turns the tray's «Показать окно» into «Открыть окно»;
  after a dead browser the stopped VirtualDom cannot redraw the menu, so it keeps «Показать окно»,
  which opens the new window all the same (p-tails-a).
- PageTip strips (`tips.*`): need a persisted dismissal store; no page renders them.
- `OverflowMenu`, `SortableList` (drag reordering): not built; domain rules reorder with ↑ / ↓.
- Flag coins cover the 65 countries of `ui.panels.country.*` (flag-icons 7.5, `assets/flags/`); any
  other code shows a code mark (servers) or an empty ringed coin (panels).
- The capability view (`helper`, p-noadmin-ui) covers Settings, the wizard, Maintenance, the
  Schedule and the start page's strip. The tray (another package's) still learns of a missing
  helper service from a refused start; the Apps page keeps its own older-service line
  (`SplitTunnelState::older_service`).
- `TextInput` is controlled: very fast synthetic typing (CDP at zero delay) can drop keystrokes.
- Reset of Windows Firewall («Аварийно»), the dashboard's «Сбросить firewall»: dropped with the old
  firewall rules (protection is WFP now).
- STUN / WebRTC egress card (no backend probe), embedded OSM map, TLS / HTTP banner cards of the
  passive probe, wizard theme step.
- Not exercised: an OS light / dark flip while running, real mouse input on the title strip / resize
  handles, scales other than 200 %, Windows 10, an elevated run.
