//! Ported vectors of `FirstRunWizard.test.tsx` (ui-servers §7.8) for the six-step wizard, plus the
//! spec's decided fixes (W-2, W-5/D-15, V-05, W-8, W-9/W-10) and the locale gate.
use vpnte_base::Msg;
use vpnte_base::i18n::Lang;
use vpnte_base::types::KillSwitchLevel;

use super::model::{Detect, KeyStatus, Model, Step};
use super::*;

fn first_run() -> Model {
    Model::new(Lang::Ru, &WizardDefaults::default())
}

fn at(step: Step) -> Model {
    let mut m = first_run();
    while m.step != step {
        assert!(m.forward());
    }
    m
}

fn check(servers: usize) -> KeyCheck {
    KeyCheck {
        servers,
        subscription: false,
    }
}

/// AT-09-014 navigation: Next walks the screens in order and stops on the last one; Back stops
/// on the first.
#[test]
fn next_and_back_walk_the_steps_in_order() {
    let mut m = first_run();
    assert_eq!(m.step, Step::Welcome);
    assert!(!m.backward());
    for expected in [
        Step::Connect,
        Step::Routing,
        Step::SmartRu,
        Step::Protection,
        Step::Done,
    ] {
        assert!(m.forward());
        assert_eq!(m.step, expected);
    }
    assert!(!m.forward());
    assert_eq!(m.step, Step::Done);
    assert!(m.backward());
    assert_eq!(m.step, Step::Protection);
    assert_eq!(Step::ALL.map(Step::index), [0, 1, 2, 3, 4, 5]);
    assert_eq!(Step::Done.next(), None);
    assert_eq!(Step::Welcome.prev(), None);
}

/// AT-09-014 "imports a validated key and enables autostart on finish": the trimmed text is
/// checked once and handed to finish.
#[test]
fn a_checked_key_is_sent_trimmed() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key(" vless://key ".into());
    let (seq, text, _) = m.begin_check().expect("check starts");
    assert_eq!(text, "vless://key");
    assert_eq!(m.key_status(), &KeyStatus::Checking);
    assert_eq!(m.begin_check(), None, "one check at a time");
    m.end_check(seq, Ok(check(1)));
    assert_eq!(m.key_status(), &KeyStatus::Valid(check(1)));
    m.autostart = true;
    let c = m.choices();
    assert_eq!(c.key, Some(KeyText("vless://key".into())));
    assert!(c.autostart);
    assert!(!m.key_left_unchecked());
}

/// AT-09-014 "does not keep a key the app rejected, and an edit drops a previous validation".
#[test]
fn an_edit_drops_the_validation_and_a_rejected_key_is_not_sent() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("vless://key".into());
    let (seq, _, _) = m.begin_check().unwrap();
    m.end_check(seq, Ok(check(2)));
    m.edit_key("garbage".into());
    assert_eq!(m.key_status(), &KeyStatus::Idle);
    let (seq, _, _) = m.begin_check().unwrap();
    m.end_check(seq, Ok(check(0)));
    assert_eq!(m.key_status(), &KeyStatus::Invalid);
    assert_eq!(m.choices().key, None);
    assert!(m.key_left_unchecked());
}

/// Lab F5 (p-follow3): a subscription the provider serves only to devices with an HWID is
/// refused without it; «Включить HWID и добавить» is offered, the next check and the import send
/// the HWID, and only after that click; an edit (another subscription) asks again.
#[test]
fn an_hwid_bound_subscription_is_added_after_the_click() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("https://panel.example/sub/abc".into());
    let (seq, _, hwid) = m.begin_check().unwrap();
    assert!(!hwid, "never before the click");
    m.end_check(seq, Err(Msg::new("servers.fetch.hwidRequired")));
    assert!(m.hwid_offer());
    assert!(m.allow_hwid());
    assert!(!m.hwid_offer());
    let (seq, _, hwid) = m.begin_check().unwrap();
    assert!(hwid);
    m.end_check(seq, Ok(check(5)));
    let c = m.choices();
    assert!(c.key.is_some() && c.send_hwid);
    m.edit_key("https://other.example/sub".into());
    let (seq, _, hwid) = m.begin_check().unwrap();
    assert!(!hwid, "another subscription asks again");
    m.end_check(seq, Err(Msg::new("servers.fetch.network")));
    assert!(!m.hwid_offer(), "only for the HWID refusal");
    assert!(!m.allow_hwid());
    assert!(!m.choices().send_hwid);
}

/// AT-09-014 "ignores an inspection result that arrives after the text was edited".
#[test]
fn a_result_for_an_older_text_is_ignored() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("vless://old".into());
    let (seq, _, _) = m.begin_check().unwrap();
    m.edit_key("vless://new".into());
    m.end_check(seq, Ok(check(1)));
    assert_eq!(m.key_status(), &KeyStatus::Idle);
    assert_eq!(m.choices().key, None);
}

/// A failed check (network) shows its message and keeps the key out; blank text never starts one.
#[test]
fn a_failed_check_keeps_the_key_out() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("   ".into());
    assert_eq!(m.begin_check(), None);
    m.edit_key("https://sub.example/x".into());
    let (seq, _, _) = m.begin_check().unwrap();
    m.end_check(seq, Err(Msg::new("errors.network")));
    assert_eq!(
        m.key_status(),
        &KeyStatus::Failed(Msg::new("errors.network"))
    );
    assert_eq!(m.choices().key, None);
}

/// W-9: the key belongs to the key connection; switching to a local proxy does not import it.
#[test]
fn a_key_is_only_sent_with_the_key_connection() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("vless://key".into());
    let (seq, _, _) = m.begin_check().unwrap();
    m.end_check(seq, Ok(check(1)));
    m.connection = Connection::LocalProxy;
    assert_eq!(m.choices().key, None);
    assert!(!m.key_left_unchecked());
}

/// Owner answer 18: Smart RU starts from what the app hands in (on for a first run, the stored
/// choice on a re-run) and is sent as picked; the demo's first run preselects it on.
#[test]
fn smart_ru_starts_from_the_defaults_and_is_sent_as_picked() {
    let first = WizardDefaults {
        smart_ru: true,
        ..WizardDefaults::default()
    };
    let mut m = Model::new(Lang::Ru, &first);
    assert!(m.choices().smart_ru);
    m.smart_ru = false;
    assert!(!m.choices().smart_ru);
    assert!(!Model::new(Lang::Ru, &WizardDefaults::default()).smart_ru);
    let demo = DemoWizardApi::new(DemoScene::FirstRun);
    assert!(demo.state().borrow().current.smart_ru);
}

/// AT-09-014 "shows the current autostart state and applies a change to it, not just enabling".
#[test]
fn autostart_starts_from_the_current_state() {
    let current = WizardDefaults {
        autostart: true,
        ..WizardDefaults::default()
    };
    let mut m = Model::new(Lang::En, &current);
    assert!(m.autostart);
    m.autostart = false;
    assert!(!m.choices().autostart);
}

/// AT-09-014 "skipping both optional steps changes nothing"; W-5 / D-15: the kill switch starts
/// Off on a first run and is only on after an explicit pick.
#[test]
fn walking_through_keeps_the_defaults() {
    let mut m = first_run();
    while m.forward() {}
    let c = m.choices();
    assert_eq!(c.key, None);
    assert!(!c.autostart);
    assert_eq!(c.kill_switch, KillSwitchLevel::Off);
    assert_eq!(c.connection, Connection::LocalProxy);
    assert_eq!(
        c.routing,
        Routing::Soft,
        "NOADMIN §0: Proxy mode unless elevated"
    );
    assert_eq!(c.lang, Lang::Ru);
}

/// V-05: a «Строгий» pick is sent as the level itself (the old wizard saved only a boolean, so
/// strict became standard after a restart); a second run starts from the current level.
#[test]
fn the_kill_switch_level_is_sent_as_picked() {
    let mut m = at(Step::Protection);
    m.kill_switch = KillSwitchLevel::Strict;
    assert_eq!(m.choices().kill_switch, KillSwitchLevel::Strict);
    let current = WizardDefaults {
        kill_switch: KillSwitchLevel::Standard,
        ..WizardDefaults::default()
    };
    assert_eq!(
        Model::new(Lang::Ru, &current).choices().kill_switch,
        KillSwitchLevel::Standard
    );
}

/// NOADMIN §2: Proxy mode works with a key from the list as well as with a local proxy, so the
/// pick is sent as made whatever the connection (the old wizard forced Tunnel with a key).
#[test]
fn either_routing_goes_with_either_connection() {
    let mut m = at(Step::Routing);
    for connection in [Connection::Key, Connection::LocalProxy] {
        m.connection = connection;
        for routing in [Routing::Hard, Routing::Soft] {
            m.routing = routing;
            assert_eq!(m.choices().routing, routing, "{connection:?}");
        }
    }
}

/// ks-a: "Always" is not a first-run choice (it needs the helper service), so nothing in the
/// wizard holds «Завершить» over the kill switch any more; a stored level passes through as is.
#[test]
fn a_stored_strict_level_passes_through_unchanged() {
    let mut m = at(Step::Protection);
    m.kill_switch = KillSwitchLevel::Strict;
    m.routing = Routing::Soft;
    assert_eq!(m.choices().kill_switch, KillSwitchLevel::Strict);
}

/// W-8: detection runs once per wizard session (Back / Next does not rescan); «Искать снова»
/// runs it again; a second start while one runs is refused.
#[test]
fn detection_runs_once_per_session() {
    let mut m = first_run();
    assert!(!m.wants_detection(), "only on the Connect screen");
    m.forward();
    assert!(m.wants_detection());
    assert!(m.begin_detect());
    assert!(!m.begin_detect());
    let proxy = LocalProxy {
        host: "127.0.0.1".into(),
        port: 2080,
        kind: ProxyKind::Socks5,
    };
    m.end_detect(Ok(Some(proxy.clone())));
    assert_eq!(m.detect, Detect::Found(proxy));
    m.forward();
    m.backward();
    assert!(!m.wants_detection());
    assert!(m.begin_detect(), "retry");
    m.end_detect(Ok(None));
    assert_eq!(m.detect, Detect::NotFound);
}

/// Pasted keys never reach a log through `Debug`.
#[test]
fn key_text_is_not_printed() {
    let mut m = at(Step::Connect);
    m.connection = Connection::Key;
    m.edit_key("vless://uuid@host:443".into());
    let (seq, _, _) = m.begin_check().unwrap();
    m.end_check(seq, Ok(check(1)));
    let printed = format!("{m:?} {:?}", m.choices());
    assert!(!printed.contains("uuid@host"), "{printed}");
    assert!(printed.contains("KeyText(..)"));
}

/// Every key the screens use resolves in both languages (from this fragment or the old app's
/// strings), plural forms included.
#[test]
fn every_used_key_exists() {
    crate::test_locales::init_locales();
    let code = [
        include_str!("view.rs"),
        include_str!("steps.rs"),
        include_str!("demo.rs"),
        include_str!("model.rs"),
    ]
    .concat();
    let mut used: Vec<&str> = code
        .split('"')
        .filter(|s| {
            ["ui.wizard.", "onboarding.", "settings.", "common."]
                .iter()
                .any(|p| s.starts_with(p))
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        })
        .collect();
    used.sort_unstable();
    used.dedup();
    assert!(used.len() > 40, "{used:?}");
    for lang in [Lang::Ru, Lang::En] {
        for key in &used {
            let text = vpnte_base::i18n::lookup(lang, key, &[("count", "2".into())], None);
            assert_ne!(&text, key, "{key} missing in {lang:?}");
        }
    }
}

fn strict_with_autostart() -> WizardChoices {
    WizardChoices {
        lang: Lang::Ru,
        connection: Connection::Key,
        routing: Routing::Hard,
        smart_ru: true,
        key: Some(KeyText("vless://a@b.example:443#x".into())),
        send_hwid: false,
        kill_switch: KillSwitchLevel::Strict,
        autostart: true,
    }
}

/// The service applies level, autostart, then import. On a failed write it
/// tries both restores in reverse order; imported profiles are kept.
#[tokio::test]
async fn demo_finish_undoes_side_effects_when_the_write_fails() {
    let api = DemoWizardApi::new(DemoScene::FinishFails);
    let err = api.finish(strict_with_autostart()).await.unwrap_err();
    assert_eq!(err.user_msg(), Msg::new("ui.wizard.demo.diskFull"));
    assert!(api.state().borrow().open, "onboarding stays incomplete");
    assert_eq!(
        *api.log().borrow(),
        [
            "kill switch: strict",
            "autostart: true",
            "import: 1 servers",
            "settings: write failed",
            "undo autostart: false",
            "undo kill switch: off",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn demo_finish_attempts_both_restores_even_if_the_first_fails() {
    let api = DemoWizardApi::new(DemoScene::RestoreFails);
    api.finish(strict_with_autostart()).await.unwrap_err();
    assert!(api.state().borrow().open);
    assert_eq!(
        &api.log().borrow()[4..],
        ["undo autostart: failed", "undo kill switch: off"]
    );
}

#[tokio::test(start_paused = true)]
async fn demo_finish_like_the_app_ignores_a_stale_key_in_proxy_mode() {
    let api = DemoWizardApi::new(DemoScene::FirstRun);
    let mut choices = strict_with_autostart();
    choices.connection = Connection::LocalProxy;
    api.finish(choices).await.unwrap();
    assert_eq!(api.state().borrow().current.servers, 0);
    assert!(
        !api.log()
            .borrow()
            .iter()
            .any(|entry| entry.starts_with("import:"))
    );
}

/// AT-09-014 "calls onComplete when saveSettings succeeds" / "skipping both optional steps
/// changes nothing": unchanged autostart and level are not touched; success closes the wizard
/// and the next opening starts from the saved values.
#[tokio::test]
async fn demo_finish_applies_only_changes_and_closes() {
    let api = DemoWizardApi::new(DemoScene::FirstRun);
    let choices = Model::new(Lang::En, &WizardDefaults::default()).choices();
    api.finish(choices).await.expect("finish");
    let state = api.state().borrow().clone();
    assert!(!state.open);
    assert_eq!(
        *api.log().borrow(),
        [
            "settings: lang=en connection=local-proxy routing=soft smart_ru=false kill=off first_run_complete"
        ]
    );
    api.reopen();
    assert!(api.state().borrow().open);
}

mod events {
    use super::*;
    use crate::test_support::{attr, button, click, input, settle};
    use dioxus::core::{ElementId, Mutation, Mutations};
    use dioxus::prelude::*;
    use std::{rc::Rc, time::Duration};

    const SUB: &str = "https://panel.example/sub/hwid";

    fn root() -> Element {
        rsx! { Wizard {} }
    }

    fn start() -> (VirtualDom, Rc<DemoWizardApi>, ElementId) {
        crate::test_locales::init_locales();
        dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
        let demo = Rc::new(DemoWizardApi::new(DemoScene::Rerun));
        let mut dom = VirtualDom::new(root).with_root_context(demo.clone() as Rc<dyn WizardApi>);
        let mut initial = Mutations::default();
        dom.rebuild(&mut initial);
        let next = button(&dom, &initial, "onboarding.next");
        (dom, demo, next)
    }

    async fn result(dom: &mut VirtualDom) -> Mutations {
        settle(dom, 3, 10).await;
        tokio::time::advance(Duration::from_secs(2)).await;
        let mut edits = Mutations::default();
        for _ in 0..5 {
            let _ = tokio::time::timeout(Duration::from_millis(20), dom.wait_for_work()).await;
            dom.render_immediate(&mut edits);
        }
        edits
    }

    async fn checking() -> (VirtualDom, Rc<DemoWizardApi>, ElementId) {
        let (mut dom, demo, next) = start();
        click(&dom, next);
        let mut step = Mutations::default();
        dom.render_immediate(&mut step);
        let field = attr(
            &dom,
            &step,
            "placeholder",
            "onboarding.importKeyPlaceholder",
        );
        let check = button(&dom, &step, "ui.wizard.connect.check");
        input(&dom, field, SUB);
        settle(&mut dom, 3, 10).await;
        click(&dom, check);
        settle(&mut dom, 3, 10).await;
        assert!(demo.log().borrow().iter().any(|x| x == "check"));
        (dom, demo, field)
    }

    #[tokio::test(start_paused = true)]
    async fn stale_retry_never_sends_hwid_for_a_replacement() {
        let (mut dom, demo, field) = checking().await;
        let edits = result(&mut dom).await;
        let retry = button(&dom, &edits, "ui.servers.add.hwidRetry");
        input(&dom, field, "https://other.example/new");
        click(&dom, retry);
        result(&mut dom).await;
        assert!(!demo.log().borrow().iter().any(|x| x == "check:hwid"));
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_input_keeps_the_check_and_its_retry() {
        let (mut dom, demo, field) = checking().await;
        input(&dom, field, SUB);
        let edits = result(&mut dom).await;
        let retry = button(&dom, &edits, "ui.servers.add.hwidRetry");
        click(&dom, retry);
        result(&mut dom).await;
        assert_eq!(
            demo.log()
                .borrow()
                .iter()
                .filter(|x| x.as_str() == "check:hwid")
                .count(),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_double_click_only_advances_one_screen() {
        let (mut dom, _demo, next) = start();
        click(&dom, next);
        click(&dom, next);
        let mut step = Mutations::default();
        dom.render_immediate(&mut step);
        let label = dom.in_runtime(|| crate::lang::translate_now("ui.wizard.connect.title", &[]));
        assert!(
            step.edits
                .iter()
                .any(|m| matches!(m,Mutation::CreateTextNode{value,..} if *value == label))
        );
    }
}
