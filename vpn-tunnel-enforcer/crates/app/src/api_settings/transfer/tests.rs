//! Exercise the real SettingsApi entry point with throw-away stores. Neither
//! native dialogs nor a real tunnel, system proxy or firewall are used here.
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use vpnte_base::{ErrorKind, i18n::Lang, types::KillSwitchLevel};
use vpnte_ui::settings::SettingsApi;

use super::super::SettingsService;
use super::super::test_support::{FakeAutostart, FakeTunnel, TempDir, backend};
use super::*;
use ConfigSection as Part;

const KEY: &str = "11111111-1111-4111-8111-111111111111";
const ALT: &str = "22222222-2222-4222-8222-222222222222";

#[derive(Default)]
struct Dialog {
    input: Mutex<Option<PathBuf>>,
    output: Mutex<Option<PathBuf>>,
    answers: Mutex<VecDeque<bool>>,
    asked: Mutex<Vec<String>>,
    refreshed: AtomicUsize,
    saved: Mutex<Vec<bool>>,
}
#[async_trait]
impl Dialogs for Dialog {
    async fn open(&self, _: Lang) -> AppResult<Option<PathBuf>> {
        Ok(self.input.lock().take())
    }
    async fn save(&self, _: Lang) -> AppResult<Option<PathBuf>> {
        Ok(self.output.lock().take())
    }
    async fn confirm(&self, question: Msg, _: Lang) -> AppResult<bool> {
        self.asked.lock().push(question.key.into_owned());
        Ok(self.answers.lock().pop_front().unwrap_or(false))
    }
    fn write(
        &self,
        path: &Path,
        bytes: &[u8],
        full: bool,
        cancel: &CancellationToken,
    ) -> AppResult<()> {
        assert!(!cancel.is_cancelled());
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?
            .write_all(bytes)?;
        self.saved.lock().push(full);
        Ok(())
    }
    fn refresh(&self, _: &Backend) {
        self.refreshed.fetch_add(1, Ordering::Relaxed);
    }
}

struct App {
    api: SettingsService,
    fake: Arc<FakeTunnel>,
    service: Arc<Service>,
    dialog: Arc<Dialog>,
    dir: TempDir,
}
impl Drop for App {
    fn drop(&mut self) {
        self.api.0.backend.shutdown.cancel();
    }
}
impl App {
    fn new() -> Self {
        let dir = TempDir::new("config-v2");
        let fake = FakeTunnel::new(false);
        let b = backend(&dir, fake.clone());
        let shared = Shared::start(b.clone(), Arc::new(FakeAutostart::default()), None, None);
        let dialog = Arc::new(Dialog::default());
        let service = Service::new(
            Arc::new(Store::open(&b.dirs.root)),
            Arc::new(Store::open(&b.dirs.root)),
            dialog.clone(),
        );
        assert!(shared.transfer.set(service.clone()).is_ok());
        Self {
            api: SettingsService(shared),
            fake,
            service,
            dialog,
            dir,
        }
    }
    fn docs(&self) -> Docs {
        Docs::read(self.b(), &self.service)
    }
    fn b(&self) -> &Backend {
        &self.api.0.backend
    }
    fn input(&self, doc: &Value) {
        let path = self.dir.0.join("selection.json");
        std::fs::write(&path, serde_json::to_vec(doc).unwrap()).unwrap();
        *self.dialog.input.lock() = Some(path);
    }
    async fn preview(&self, doc: &Value) -> ImportPreview {
        self.input(doc);
        self.api.pick_config_import().await.unwrap().unwrap()
    }
    async fn apply(&self, p: ImportPreview) -> AppResult<()> {
        self.api
            .apply_config_import(p.id, p.sections, ImportMode::Replace)
            .await
    }
    fn answer(&self, answers: &[bool]) {
        self.dialog.answers.lock().extend(answers);
    }
    async fn export(&self, name: &str, mode: ExportMode) -> AppResult<Value> {
        let path = self.dir.0.join(name);
        *self.dialog.output.lock() = Some(path.clone());
        self.api.export_config(mode).await?;
        vpnte_core::transfer::parse(&std::fs::read(path)?)
    }
}

fn profile(id: &str, key: &str) -> Value {
    json!({"id":id,"name":"Synthetic","protocol":"vless","server":"fixture.test","port":443,
           "status":"unknown","groupId":"manual","clientDevice":"ios",
           "outbound":{"type":"vless","server":"fixture.test","server_port":443,"uuid":key,
                       "tls":{"enabled":true,"server_name":"fixture.test"}}})
}
fn all() -> Value {
    json!({
        "version":"2.0",
        "profiles":[profile("first",KEY)],
        "serverGroups":[{"id":"manual","name":"Transfer Test","status":"unknown","source":"manual","importedAt":3}],
        "schedules":[{"id":"weekday","name":"Synthetic schedule","enabled":true,"days":[1,2],
            "startTime":"09:00","endTime":"10:00","profileId":"first","mode":"direct"}],
        "rotation":{"enabled":true,"intervalMinutes":17,"order":"sequential","profileIds":["first"],
            "currentIndex":0,"nextRotationAt":1234},
        "dns":[{"id":"resolver","name":"Synthetic","primary":"192.0.2.1","secondary":"192.0.2.2"}],
        "activeDnsProfileId":"resolver",
        "domainRouting":[{"id":"route","pattern":"test.example","action":"vpn","priority":1}],
        "splitTunnel":[{"id":"app","name":"Fixture","kind":"app","path":r"C:\Fixture\local.exe","rule":"vpn"}],
        "themes":[{"id":"user-theme","name":"Transfer Theme","isCustom":true,"mode":"dark","colors":{"accent":"#123456"}}],
        "killSwitch":{"level":"standard","exceptions":[{"type":"ip","value":"192.0.2.26","label":"Synthetic exception","id":"test"}]},
        "appSettings":{"locale":"ru","minimizeToTray":false,"activeThemeId":"user-theme"},
        "notifications":{"method":"inApp","sound":false}
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_eleven_electron_sections_commit_together_and_roundtrip_without_activating_timers() {
    let a = App::new();
    let before = a.docs();
    let p = a.preview(&all()).await;
    assert_eq!(p.file_name, "selection.json");
    assert_eq!(p.sections, Part::ALL);
    assert_eq!(p.invalid_entries, 0);
    assert!(a.docs() == before);
    a.answer(&[true, true, true]);
    a.apply(p).await.unwrap();
    let b = a.b();
    assert_eq!(
        a.dialog.asked.lock().as_slice(),
        [
            "app.settings.transfer.network",
            "app.settings.transfer.policy",
            "app.settings.transfer.exceptions"
        ]
    );
    assert_eq!(b.settings.read(|s| s.locale), Some(Lang::Ru));
    assert!(!b.settings.read(|s| s.minimize_to_tray));
    assert_eq!(b.settings.read(|s| s.active_theme_id.clone()), "user-theme");
    assert_eq!(
        b.settings.read(|s| s.kill_switch),
        KillSwitchLevel::Standard
    );
    assert_eq!(*a.fake.level.lock(), KillSwitchLevel::Standard);
    assert_eq!(b.protection.read(|d| d.settings.exceptions.len()), 1);
    assert_eq!(b.servers.read(|d| d.profiles.len()), 1);
    assert_eq!(b.rules.read(|d| d.active_dns().unwrap().id), "resolver");
    assert_eq!(b.rules.read(|d| d.domain_rules.len()), 1);
    assert!(!a.service.schedules.read(|s| s.schedules[0].enabled));
    assert!(!a.service.rotation.read(|r| r.enabled));
    assert!(a.service.rotation.read(|r| r.next_rotation_at.is_none()));
    assert!(a.fake.applied.lock().is_empty());
    assert_eq!(a.dialog.refreshed.load(Ordering::Relaxed), 1);
    for name in [
        "profiles",
        "protection",
        "schedules",
        "rotation",
        "settings",
        "rules",
        "themes",
    ] {
        assert!(b.dirs.root.join(format!("{name}.json")).is_file(), "{name}");
    }
    assert!(!b.dirs.root.join("config-import.pending").exists());
    let raw = std::fs::read_to_string(b.dirs.root.join("profiles.json")).unwrap();
    assert!(!raw.contains(KEY), "profile key must be sealed at rest");
    a.answer(&[true]);
    let doc = a
        .export("full.json", ExportMode::WithSecrets)
        .await
        .unwrap();
    assert_eq!(doc["profiles"][0]["outbound"]["uuid"], KEY);
    assert_eq!(doc["notifications"]["method"], "inapp");
    assert_eq!(doc["rotation"]["enabled"], false);
    assert_eq!(doc["schedules"][0]["enabled"], false);
    let other = App::new();
    let p = other.preview(&doc).await;
    assert_eq!(p.invalid_entries, 0);
    other.answer(&[true, true, true]);
    other.apply(p).await.unwrap();
    assert_eq!(other.b().rules.snapshot(), b.rules.snapshot());
    assert_eq!(other.b().protection.snapshot(), b.protection.snapshot());
    assert_eq!(other.b().themes.snapshot(), b.themes.snapshot());
    assert_eq!(
        other.service.rotation.snapshot(),
        a.service.rotation.snapshot()
    );
    assert_eq!(
        other.service.schedules.snapshot(),
        a.service.schedules.snapshot()
    );
    assert_eq!(
        other.b().servers.read(|d| d.profiles[0].identity()),
        b.servers.read(|d| d.profiles[0].identity())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shareable_export_never_copies_unknown_fields_and_full_needs_consent_each_time() {
    let a = App::new();
    let p = a.preview(&all()).await;
    a.answer(&[true, true, true]);
    a.apply(p).await.unwrap();
    a.b()
        .settings
        .update(|s| {
            s.extra.insert("unknown".into(), json!("private-token"));
        })
        .unwrap();
    a.b()
        .rules
        .update(|d| {
            d.extra.insert("unknown".into(), json!("private-domain"));
        })
        .unwrap();
    a.dialog.asked.lock().clear();
    let redacted = a.export("share.json", ExportMode::Redacted).await.unwrap();
    assert!(a.dialog.asked.lock().is_empty());
    assert_eq!(redacted["redacted"], true);
    let text = redacted.to_string();
    for needle in [
        KEY,
        "fixture.test",
        "192.0.2.",
        "test.example",
        "local.exe",
        "user-theme",
        "private-",
        "Synthetic",
        "Transfer Theme",
        "Transfer Test",
    ] {
        assert!(!text.contains(needle), "unexpected {needle}");
    }
    assert_eq!(
        a.export("denied.json", ExportMode::WithSecrets)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
    assert!(!a.dir.0.join("denied.json").exists());
    a.answer(&[true]);
    let exported = a
        .export("ok.json", ExportMode::WithSecrets)
        .await
        .unwrap()
        .to_string();
    assert!(exported.contains(KEY));
    assert!(!exported.contains("private-"));
    assert_eq!(
        a.export("again.json", ExportMode::WithSecrets)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
    assert_eq!(*a.dialog.saved.lock(), [false, true]);
    let original = std::fs::read(a.dir.0.join("share.json")).unwrap();
    assert!(a.export("share.json", ExportMode::Redacted).await.is_err());
    assert_eq!(std::fs::read(a.dir.0.join("share.json")).unwrap(), original);
}

fn preferences(lang: &str) -> Value {
    json!({"version":"2.0","appSettings":{"locale":lang}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bytes_are_pinned_and_a_late_window_cannot_apply_or_discard_another_selection() {
    let a = App::new();
    let first = a.preview(&preferences("en")).await;
    let current = a.preview(&preferences("ru")).await;
    assert_ne!(first.id, current.id);
    a.api.discard_config_import(first.id);
    assert_eq!(a.apply(first).await.unwrap_err().kind, ErrorKind::Conflict);
    a.input(&preferences("en"));
    a.apply(current.clone()).await.unwrap();
    assert_eq!(a.b().lang(), Lang::Ru);
    assert_eq!(
        a.apply(current).await.unwrap_err().kind,
        ErrorKind::Conflict
    );
    let last = a.preview(&preferences("en")).await;
    a.api.discard_config_import(last.id);
    assert!(a.service.slot.lock().is_none());
    assert_eq!(a.apply(last).await.unwrap_err().kind, ErrorKind::Conflict);
    assert_eq!(a.b().lang(), Lang::Ru);
}

#[tokio::test]
async fn expiry_and_shutdown_drop_the_pinned_bytes_without_a_second_click() {
    let a = App::new();
    let p = a.preview(&preferences("ru")).await;
    tokio::time::pause();
    tokio::time::advance(TTL + Duration::from_secs(1)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(a.service.slot.lock().is_none());
    assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Conflict);
    tokio::time::resume();
    let _ = a.preview(&preferences("ru")).await;
    a.b().shutdown.cancel();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(a.service.slot.lock().is_none());
    assert_eq!(
        a.api
            .export_config(ExportMode::Redacted)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_selection_is_single_use_and_an_excluded_invalid_policy_does_not_touch_the_network()
{
    let a = App::new();
    let doc = json!({"version":"2.0","killSwitch":{"exceptions":[]},"appSettings":{"locale":"ru"}});
    for chosen in [
        vec![],
        vec![Part::Dns],
        vec![Part::AppSettings; 2],
        vec![Part::KillSwitch],
    ] {
        let p = a.preview(&doc).await;
        assert_eq!(p.invalid_entries, 1);
        assert_eq!(
            a.api
                .apply_config_import(p.id, chosen, ImportMode::Merge)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Validation
        );
        assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Conflict);
    }
    let current = a.preview(&doc).await;
    a.fake.status.send_modify(|s| s.running = true);
    a.api
        .apply_config_import(current.id, vec![Part::AppSettings], ImportMode::Replace)
        .await
        .unwrap();
    assert_eq!(a.b().lang(), Lang::Ru);
    assert!(a.dialog.asked.lock().is_empty());
    assert_eq!(*a.fake.level.lock(), KillSwitchLevel::Off);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_mutation_after_refusal_at_any_protection_prompt_or_while_a_session_runs() {
    let a = App::new();
    let before = a.docs();
    for answers in [vec![false], vec![true, false], vec![true, true, false]] {
        let p = a.preview(&all()).await;
        a.answer(&answers);
        assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Cancelled);
        assert!(a.docs() == before);
    }
    let p = a.preview(&all()).await;
    a.fake.status.send_modify(|s| s.running = true);
    a.answer(&[true, true, true]);
    assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Conflict);
    assert!(a.docs() == before);
    assert_eq!(*a.fake.level.lock(), KillSwitchLevel::Off);
    assert_eq!(a.dialog.refreshed.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_store_or_an_outstanding_undo_log_stops_the_entire_batch() {
    let a = App::new();
    let p = a.preview(&all()).await;
    a.b().settings.update(|s| s.autostart = true).unwrap();
    let before = a.docs();
    a.answer(&[true, true, true]);
    assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Conflict);
    assert!(a.docs() == before);
    let marker = a.b().dirs.root.join("config-import.pending");
    std::fs::write(&marker, b"fixture-other-operation").unwrap();
    let p = a.preview(&all()).await;
    a.answer(&[true, true, true]);
    assert!(a.apply(p).await.is_err());
    assert_eq!(std::fs::read(marker).unwrap(), b"fixture-other-operation");
    assert!(a.docs() == before);
    assert_eq!(*a.fake.level.lock(), KillSwitchLevel::Off);
    assert!(!a.b().dirs.root.join("protection.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn importing_one_key_does_not_redirect_an_existing_enabled_schedule() {
    let a = App::new();
    let mut doc = all();
    doc["profiles"] = json!([profile("first", KEY), profile("second", ALT)]);
    doc["schedules"][0]["profileId"] = json!("second");
    let p = a.preview(&doc).await;
    a.answer(&[true, true, true]);
    a.apply(p).await.unwrap();
    a.service
        .schedules
        .update(|s| s.schedules[0].enabled = true)
        .unwrap();
    let before = a.docs();
    let p = a
        .preview(&json!({"version":"2.0","profiles":[profile("second",KEY)]}))
        .await;
    assert_eq!(
        a.api
            .apply_config_import(p.id, p.sections, ImportMode::Merge)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Conflict
    );
    assert!(a.docs() == before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_merge_reports_skips_and_never_arms_or_erases_an_unselected_section() {
    let a = App::new();
    let doc = json!({"version":"2.0","appSettings":{"locale":"ru","autostart":true},"dns":[{"id":"bad"}]});
    let p = a.preview(&doc).await;
    assert_eq!(p.invalid_entries, 2);
    assert_eq!(
        a.api
            .apply_config_import(p.id, p.sections, ImportMode::Merge)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
    assert_eq!(a.b().settings.snapshot().locale, None);
    a.answer(&[true]);
    let p = a.preview(&doc).await;
    a.api
        .apply_config_import(p.id, p.sections, ImportMode::Merge)
        .await
        .unwrap();
    assert!(!a.b().settings.snapshot().autostart);
    assert_eq!(a.b().lang(), Lang::Ru);
    assert_eq!(
        *a.dialog.asked.lock(),
        [
            "app.settings.transfer.partial",
            "app.settings.transfer.partial"
        ]
    );
    let p=a.preview(&json!({"version":"2.0","redacted":true,"killSwitch":{"level":"strict","exceptions":[]}})).await;
    assert_eq!(a.apply(p).await.unwrap_err().kind, ErrorKind::Validation);
    assert_eq!(*a.fake.level.lock(), KillSwitchLevel::Off);
}

#[test]
fn untrusted_exception_labels_and_program_paths_are_refused_before_disk_access() {
    let old = vpnte_winnet::wfp::ProtectionSettings::default();
    for path in [
        r"\\example.test\share\test.exe",
        r"C:\test.exe:stream.exe",
        r"C:\..\test.exe",
        r"C:\file.txt",
        "C:\\hi\u{202e}.exe",
    ] {
        let data = json!({"level":"off","exceptions":[{"type":"app","id":"test","value":path,"label":"test"}]});
        assert!(policy::plan(&old, &data, false).is_err());
    }
    let row = json!({"type":"ip","id":"test","value":"192.0.2.30","label":"a\nb"});
    assert!(policy::plan(&old, &json!({"level":"off","exceptions":[row]}), false).is_err());
    let row = json!({"type":"ip","id":"test","value":"192.0.2.30","label":"Allowed"});
    assert!(policy::plan(&old, &json!({"level":"off","exceptions":[row,row]}), false).is_err());
}

#[tokio::test]
async fn a_queued_theme_choice_is_rechecked_after_a_replacement() {
    let app = App::new();
    let selected = app.preview(&all()).await;
    app.api
        .apply_config_import(selected.id, vec![Part::Themes], ImportMode::Replace)
        .await
        .unwrap();
    let shared = app.api.0.clone();
    let held = shared.writes.lock().await;
    let waiting = super::super::actions::set_theme(&shared, "user-theme".into());
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _=&mut waiting => panic!("the settings writer is still owned"),
        ()=tokio::task::yield_now()=>()
    }
    // The existing owner removes a custom theme in the meantime.
    shared
        .backend
        .themes
        .update(|themes| themes.custom_themes.clear())
        .unwrap();
    drop(held);
    assert!(matches!(waiting.await,Err(e) if e.kind==ErrorKind::Validation));
    assert_ne!(
        shared.backend.settings.read(|s| s.active_theme_id.clone()),
        "user-theme"
    );
}
