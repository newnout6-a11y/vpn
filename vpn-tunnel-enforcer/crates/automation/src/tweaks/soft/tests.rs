//! Soft mode end to end on throw-away places: an in-memory system proxy, an HKCU test key instead
//! of `HKCU\Environment`, temp directories instead of `~\.gradle` and `%APPDATA%\Google`.
use std::sync::Arc;

use vpnte_base::AppError;
use vpnte_winnet::env::EnvValue;
use vpnte_winnet::sysproxy::ProxyConfig;

use super::*;
use crate::test_support::{TempDir, TestKey};
use crate::tweaks::journal::no_registry;
use crate::tweaks::test_support::{FakeProxy, corporate};

fn system(key: &TestKey, dir: &TempDir, proxy: &Arc<FakeProxy>) -> SoftSystem {
    SoftSystem {
        proxy: proxy.clone(),
        env: UserEnv::under(&key.0),
        git: None,
        gradle_home: Some(dir.path().join(".gradle")),
        studio_root: Some(dir.path().join("Google")),
        broadcast: false,
        check_user: false,
    }
}

fn soft(key: &TestKey, dir: &TempDir) -> Soft {
    soft_with(key, dir, &FakeProxy::with(ProxyConfig::default()))
}

fn soft_with(key: &TestKey, dir: &TempDir, proxy: &Arc<FakeProxy>) -> Soft {
    let journal = Arc::new(Journal::open(&dir.path().join("data"), no_registry));
    Soft::new(journal, system(key, dir, proxy))
}

fn addr(s: &str) -> HostPort {
    HostPort::parse(s).unwrap()
}

/// E1 (F-117) and AT-09-003: a `REG_EXPAND_SZ` original comes back as `REG_EXPAND_SZ`, and long
/// values round-trip byte-exact (no `setx` truncation at 1024 characters).
#[test]
fn originals_come_back_with_their_type_and_length() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let soft = soft(&key, &dir);
    let env = UserEnv::under(&key.0);
    let expand = EnvValue::Expandable("http://%PROXY_HOST%:8080".into());
    env.set("HTTP_PROXY", &expand).unwrap();
    for len in [1023, 1024, 1025, 4096] {
        let long = EnvValue::Plain("x".repeat(len));
        env.set("ALL_PROXY", &long).unwrap();
        soft.apply_blocking(
            &addr("127.0.0.1:10808"),
            ProxyKind::Socks5,
            DevTargets::default(),
        )
        .unwrap();
        let socks = Some(EnvValue::Plain("socks5h://127.0.0.1:10808".into()));
        assert_eq!(env.get("HTTP_PROXY").unwrap(), socks);
        assert_eq!(env.get("ALL_PROXY").unwrap(), socks);
        assert_eq!(
            env.get("NO_PROXY").unwrap(),
            Some(EnvValue::Plain(env::NO_PROXY.into()))
        );
        assert!(soft.is_applied());
        assert!(soft.rollback_blocking().is_complete());
        assert_eq!(
            env.get("HTTP_PROXY").unwrap(),
            Some(expand.clone()),
            "{len}"
        );
        assert_eq!(env.get("ALL_PROXY").unwrap(), Some(long), "{len}");
        assert_eq!(env.get("HTTPS_PROXY").unwrap(), None);
        assert_eq!(env.get("NO_PROXY").unwrap(), None);
        assert!(!soft.is_applied());
    }
}

/// Missing tools are reported as not detected and nothing is created for them (spec AS1).
#[test]
fn missing_tools_are_skipped_without_creating_anything() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let soft = soft(&key, &dir);
    let all = DevTargets {
        git: true,
        gradle: true,
        android_studio: true,
    };
    let report = soft
        .apply_blocking(&addr("127.0.0.1:10808"), ProxyKind::Socks5, all)
        .unwrap();
    assert_eq!(report.applied, vec![Feature::SoftProxy, Feature::SoftEnv]);
    assert_eq!(
        report.not_detected,
        vec![Feature::DevGit, Feature::DevGradle, Feature::DevStudio]
    );
    assert!(!dir.path().join(".gradle").exists());
    assert!(!dir.path().join("Google").exists());
    let status = soft.status_blocking();
    assert_eq!(
        (status.env, status.gradle),
        (TweakState::On, TweakState::Off)
    );
    assert!(soft.rollback_blocking().is_complete());
    let err: AppError = TweakError::NotDetected(Feature::DevGit).into();
    assert_eq!(err.user_msg().args[0].1, "Git");
}

/// Spec G6: the dev targets belong to the Soft session. A refresh that drops a target rolls it
/// back; the stop rolls back everything and leaves the user's own lines untouched.
#[test]
fn dev_targets_follow_the_session() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let soft = soft(&key, &dir);
    let gradle_home = dir.path().join(".gradle");
    std::fs::create_dir_all(&gradle_home).unwrap();
    let props = gradle_home.join("gradle.properties");
    std::fs::write(&props, "org.gradle.jvmargs=-Xmx1g\n").unwrap();
    let install = dir.path().join("Google").join("AndroidStudio2024.2");
    std::fs::create_dir_all(&install).unwrap();
    let settings = studio::settings_file(&install);

    let both = DevTargets {
        gradle: true,
        android_studio: true,
        ..DevTargets::default()
    };
    let report = soft
        .apply_blocking(&addr("[::1]:10808"), ProxyKind::Socks5, both)
        .unwrap();
    assert_eq!(
        report.applied,
        vec![
            Feature::SoftProxy,
            Feature::SoftEnv,
            Feature::DevGradle,
            Feature::DevStudio
        ]
    );
    let text = std::fs::read_to_string(&props).unwrap();
    assert!(
        text.starts_with("org.gradle.jvmargs=-Xmx1g\n# >>> VPN Tunnel Enforcer (managed) >>>\n")
    );
    assert!(text.contains("systemProp.socksProxyHost=::1\nsystemProp.socksProxyPort=10808\n"));
    let xml = std::fs::read_to_string(&settings).unwrap();
    assert!(
        xml.contains(r#"<option name="PROXY_HOST" value="::1" />"#),
        "{xml}"
    );
    assert!(xml.contains(r#"<option name="PROXY_TYPE_IS_SOCKS" value="true" />"#));
    assert!(!studio::vmoptions_file(&install).exists(), "never created");
    let status = soft.status_blocking();
    assert_eq!(
        (status.env, status.gradle, status.android_studio, status.git),
        (
            TweakState::On,
            TweakState::On,
            TweakState::On,
            TweakState::Off
        )
    );

    let gradle_only = DevTargets {
        gradle: true,
        ..DevTargets::default()
    };
    let report = soft
        .apply_blocking(&addr("127.0.0.1:10809"), ProxyKind::Http, gradle_only)
        .unwrap();
    assert_eq!(report.dropped.restored.len(), 4, "the four IDE options");
    assert!(
        !settings.exists(),
        "the created settings file is removed again"
    );
    let text = std::fs::read_to_string(&props).unwrap();
    assert!(text.contains("systemProp.https.proxyPort=10809\n"));
    assert!(!text.contains("socksProxy"));

    assert!(soft.rollback_blocking().is_complete());
    assert_eq!(
        std::fs::read_to_string(&props).unwrap(),
        "org.gradle.jvmargs=-Xmx1g\n"
    );
    assert_eq!(UserEnv::under(&key.0).get("HTTP_PROXY").unwrap(), None);
}

/// The async API runs the same work on the blocking pool.
#[tokio::test]
async fn async_api_round_trip() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let soft = soft(&key, &dir);
    soft.apply(
        addr("localhost:1080"),
        ProxyKind::Http,
        DevTargets::default(),
    )
    .await
    .unwrap();
    assert_eq!(soft.status().await.unwrap().env, TweakState::On);
    assert_eq!(
        UserEnv::under(&key.0).get("HTTPS_PROXY").unwrap(),
        Some(EnvValue::Plain("http://localhost:1080".into()))
    );
    assert!(soft.rollback().await.unwrap().is_complete());
    assert_eq!(soft.status().await.unwrap().env, TweakState::Off);
}

/// The opt-in list is stored by the app next to its camelCase settings; missing fields are off.
#[test]
fn dev_targets_are_camel_case() {
    let dev = DevTargets {
        android_studio: true,
        ..DevTargets::default()
    };
    let json = serde_json::to_value(dev).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"git": false, "gradle": false, "androidStudio": true})
    );
    let read: DevTargets = serde_json::from_str(r#"{"androidStudio": true}"#).unwrap();
    assert_eq!(read, dev);
}

/// NOADMIN §2: Soft points the system proxy at the mixed inbound for every protocol (loopback and
/// local names direct, setup script and auto-detection off), keeps the original across a
/// refresh, and restores it exactly on stop.
#[test]
fn the_system_proxy_follows_the_session_and_comes_back_exactly() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(corporate());
    let soft = soft_with(&key, &dir, &proxy);
    assert_eq!(soft.status_blocking().system_proxy, ProxyOwner::User);

    let none = DevTargets::default();
    soft.apply_blocking(&addr("127.0.0.1:10808"), ProxyKind::Socks5, none)
        .unwrap();
    let ours = proxy.get();
    assert_eq!(
        (ours.use_proxy, ours.server.as_str(), ours.bypass.as_str()),
        (true, "127.0.0.1:10808", "localhost;127.0.0.1;[::1];<local>")
    );
    assert!(!ours.use_pac && !ours.auto_detect && ours.pac_url.is_empty());
    assert_eq!(
        UserEnv::under(&key.0).get("ALL_PROXY").unwrap(),
        Some(EnvValue::Plain("socks5h://127.0.0.1:10808".into())),
        "the variables keep the session's scheme"
    );
    assert_eq!(soft.status_blocking().system_proxy, ProxyOwner::Ours);

    soft.apply_blocking(&addr("127.0.0.1:10809"), ProxyKind::Http, none)
        .unwrap();
    assert_eq!(proxy.get().server, "127.0.0.1:10809");
    let report = soft.rollback_blocking();
    assert!(report.is_complete());
    assert!(report.restored.contains(&Target::SystemProxy));
    assert_eq!(
        proxy.get(),
        corporate(),
        "the original, not the first Soft value"
    );
    assert_eq!(soft.status_blocking().system_proxy, ProxyOwner::User);
    assert!(!soft.is_applied());
}

/// F-121 for the system proxy: settings the user changed while Soft was on are kept on stop.
#[test]
fn a_system_proxy_the_user_changed_is_kept() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(ProxyConfig::default());
    let soft = soft_with(&key, &dir, &proxy);
    soft.apply_blocking(
        &addr("127.0.0.1:10808"),
        ProxyKind::Http,
        DevTargets::default(),
    )
    .unwrap();
    let theirs = ProxyConfig {
        auto_detect: true,
        ..proxy.get()
    };
    *proxy.config.lock() = theirs.clone();
    assert_eq!(soft.status_blocking().system_proxy, ProxyOwner::User);
    let report = soft.rollback_blocking();
    assert_eq!(report.kept_user_value, vec![Target::SystemProxy]);
    assert!(report.is_complete());
    assert_eq!(proxy.get(), theirs);
    assert!(!soft.is_applied());
}

/// An unreadable system proxy aborts the whole apply: no variable is written either; a refused
/// write is undone the same way.
#[test]
fn a_system_proxy_that_fails_changes_nothing() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(corporate());
    let soft = soft_with(&key, &dir, &proxy);
    let env = UserEnv::under(&key.0);
    let apply = || {
        soft.apply_blocking(
            &addr("127.0.0.1:10808"),
            ProxyKind::Http,
            DevTargets::default(),
        )
    };

    proxy
        .fail_read
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let err = apply().unwrap_err();
    assert_eq!(err.user_msg().key, "automation.tweaks.unreadable");
    assert_eq!(soft.status_blocking().system_proxy, ProxyOwner::Unreadable);
    proxy
        .fail_read
        .store(false, std::sync::atomic::Ordering::Relaxed);

    proxy
        .fail_write
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let err = apply().unwrap_err();
    assert_eq!(err.user_msg().key, "automation.tweaks.writeFailed");

    assert!(proxy.writes.lock().is_empty());
    assert_eq!(proxy.get(), corporate());
    assert_eq!(env.get("HTTP_PROXY").unwrap(), None);
    assert!(!soft.is_applied());
}

/// ks-b: another program takes the system proxy during a session: the read-back says so, and
/// «Вернуть» puts ours back; the user's original setting still comes back at the end.
#[test]
fn a_taken_proxy_is_seen_and_reclaimed() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(corporate());
    let soft = soft_with(&key, &dir, &proxy);
    assert!(
        !soft.reclaim_proxy_blocking().unwrap(),
        "nothing journalled"
    );
    let ours = addr("127.0.0.1:20809");
    soft.apply_blocking(&ours, ProxyKind::Http, DevTargets::default())
        .unwrap();
    assert_eq!(soft.proxy_owner_blocking(), ProxyOwner::Ours);

    *proxy.config.lock() = ProxyConfig {
        use_proxy: true,
        server: "127.0.0.1:7890".into(),
        ..ProxyConfig::default()
    };
    assert_eq!(soft.proxy_owner_blocking(), ProxyOwner::User);
    assert!(soft.reclaim_proxy_blocking().unwrap());
    assert_eq!(soft.proxy_owner_blocking(), ProxyOwner::Ours);
    assert_eq!(proxy.get(), sysproxy::applied(&ours));

    assert!(soft.rollback_blocking().is_complete());
    assert_eq!(proxy.get(), corporate());
}

/// ks-b: the crash watcher, with its own journal copy, rolls back the whole session its app left.
#[test]
fn the_watcher_rolls_back_the_session_its_app_left() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(corporate());
    let app = soft_with(&key, &dir, &proxy);
    app.apply_blocking(
        &addr("127.0.0.1:20809"),
        ProxyKind::Http,
        DevTargets::default(),
    )
    .unwrap();

    let watcher = soft_with(&key, &dir, &proxy);
    let report = watcher.rollback_left_by(Writer::current(), |_| {});
    assert!(report.is_some_and(|r| r.is_complete()));
    assert_eq!(proxy.get(), corporate());
    let env = UserEnv::under(&key.0);
    assert_eq!(env.get("HTTP_PROXY").unwrap(), None);
    assert!(!watcher.is_applied());
}

/// RU-2026 14c: the logon restore leaves a live writer's session alone (the app started at this
/// sign-in owns it) and rolls back the session of a writer that is gone.
#[test]
fn the_logon_restore_rolls_back_only_a_gone_writer_s_session() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let proxy = FakeProxy::with(corporate());
    let app = soft_with(&key, &dir, &proxy);
    let ours = addr("127.0.0.1:20809");
    app.apply_blocking(&ours, ProxyKind::Http, DevTargets::default())
        .unwrap();

    let restore = soft_with(&key, &dir, &proxy);
    assert_eq!(
        restore.rollback_orphaned(),
        None,
        "a live session is not touched"
    );
    assert_eq!(proxy.get(), sysproxy::applied(&ours));

    // Missing evidence of the writer's start is not evidence that it exited.
    let unknown = Writer {
        started: 0,
        ..Writer::current()
    };
    vpnte_core::store::Store::<crate::tweaks::journal::TweakDoc>::open(&dir.path().join("data"))
        .update(|d| d.writer = Some(unknown))
        .unwrap();
    assert_eq!(restore.rollback_orphaned(), None);
    assert_eq!(proxy.get(), sysproxy::applied(&ours));
    assert!(restore.is_applied());

    // The app died with the session (a power loss): its PID no longer runs.
    let gone = Writer {
        pid: u32::MAX - 3,
        started: 1,
    };
    vpnte_core::store::Store::<crate::tweaks::journal::TweakDoc>::open(&dir.path().join("data"))
        .update(|d| d.writer = Some(gone))
        .unwrap();
    let report = restore.rollback_orphaned();
    assert!(report.is_some_and(|r| r.is_complete()));
    assert_eq!(proxy.get(), corporate());
    assert_eq!(UserEnv::under(&key.0).get("HTTP_PROXY").unwrap(), None);
    assert!(!restore.is_applied());
}

/// The events of the code run under [`lines_of`], each as `field=value` text.
struct Lines(Arc<parking_lot::Mutex<Vec<String>>>);

impl tracing::Subscriber for Lines {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={v:?} ", f.name()));
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().push(text.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The log lines `run` writes on this thread.
fn lines_of(run: impl FnOnce()) -> Vec<String> {
    // With one registered subscriber tracing-core asks the *current thread's* default about a
    // callsite seen for the first time: another test's thread (no subscriber) would switch our
    // callsites off for good. A second registered one makes it ask every registered subscriber.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let lines = Arc::new(parking_lot::Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Lines(lines.clone()), run);
    std::mem::take(&mut *lines.lock())
}

/// speed3 S3-12 (lab live-10: a cold 0.3 s in the first Proxy connect after the app starts): an
/// apply writes a timed line for its plan, each system proxy call (the baseline read, the write,
/// its read-back) and the journal with the variables' total; never a value. A read-back outside
/// an apply writes none.
#[test]
fn an_apply_times_its_steps_without_values() {
    let (key, dir) = (TestKey::new("tweaks"), TempDir::new("tweaks"));
    let soft = soft(&key, &dir);
    let none = DevTargets::default();
    let lines = lines_of(|| {
        soft.apply_blocking(&addr("127.0.0.1:10808"), ProxyKind::Socks5, none)
            .unwrap();
    });
    let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    assert_eq!(count("soft step: planned"), 1, "{lines:?}");
    assert_eq!(count(r#"step="system proxy" op="read""#), 2, "{lines:?}");
    assert_eq!(count(r#"step="system proxy" op="write""#), 1, "{lines:?}");
    let journal = lines.iter().find(|l| l.contains("journal applied"));
    assert!(journal.is_some_and(|l| l.contains("env_calls=") && !l.contains("env_calls=0")));
    assert!(lines.iter().all(|l| l.contains("ms=")), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l.contains("10808")),
        "no value: {lines:?}"
    );
    let quiet = lines_of(|| {
        soft.status_blocking();
    });
    assert!(quiet.is_empty(), "{quiet:?}");
}
