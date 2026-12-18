//! A subscription can replace a key without removing its row. Drive the real
//! dialog in a VirtualDom, with independently held backend replies.
use super::*;
use crate::servers::actions::Actions;
use crate::servers::detail::ServerDetail;
use crate::servers::state::Store;

fn hold<T>(queue: &RefCell<VecDeque<Reply<T>>>) -> oneshot::Sender<AppResult<T>> {
    let (tx, rx) = oneshot::channel();
    queue.borrow_mut().push_back(rx);
    tx
}

fn detail_root() -> Element {
    let api = use_context::<Rc<dyn ServersApi>>();
    let slot = use_context::<Rc<RefCell<Option<Store>>>>();
    let toasts = crate::widgets::Toasts::use_provider();
    let store = use_hook(|| {
        let mut store = Store::new(
            dioxus::core::current_scope_id(),
            api.state().borrow().clone(),
            Vec::new(),
        );
        store.detail.set(Some("s1".into()));
        store
    });
    use_context_provider(|| Actions { store, api, toasts });
    slot.replace(Some(store));
    rsx! { ServerDetail {} }
}

fn detail(api: &Rc<FakeApi>) -> (VirtualDom, Store) {
    crate::test_locales::init_locales();
    list_of(api, &["s1"]);
    let slot: Rc<RefCell<Option<Store>>> = Rc::default();
    let api: Rc<dyn ServersApi> = api.clone();
    let mut dom = VirtualDom::new(detail_root)
        .with_root_context(api)
        .with_root_context(slot.clone());
    dom.rebuild_in_place();
    let store = slot.borrow().expect("store");
    (dom, store)
}

#[tokio::test(start_paused = true)]
async fn same_id_new_endpoint_drops_old_reads_but_rename_does_not() {
    let api = fake();
    let old_probe = hold(&api.probes);
    let old_geo = hold(&api.locations);
    let (mut dom, mut store) = detail(&api);
    settle(&mut dom, 6, 20).await;
    assert!(
        api.probes.borrow().is_empty() && api.locations.borrow().is_empty(),
        "both reads have started"
    );
    let new_probe = hold(&api.probes);
    let new_geo = hold(&api.locations);
    dom.in_runtime(|| store.view.write().servers[0].name = "renamed".into());
    settle(&mut dom, 6, 20).await;
    assert!(
        !old_probe.is_closed() && !old_geo.is_closed(),
        "a label change keeps the work"
    );
    // key_tag is zero for unreadable keys; the address must still invalidate the detail.
    dom.in_runtime(|| store.view.write().servers[0].host = "new.example.net".into());
    settle(&mut dom, 6, 20).await;
    assert!(
        old_probe.is_closed() && old_geo.is_closed(),
        "late replies for the old endpoint must have nowhere to land"
    );
    assert!(
        api.probes.borrow().is_empty() && api.locations.borrow().is_empty(),
        "new endpoint starts fresh reads"
    );
    new_probe
        .send(Ok(ProbeReport {
            resolved_ips: vec!["198.51.100.27".parse().unwrap()],
            ..ProbeReport::default()
        }))
        .unwrap();
    new_geo
        .send(Ok(Some(GeoInfo {
            city: Some("New location".into()),
            ..GeoInfo::default()
        })))
        .unwrap();
    let fresh = render(&mut dom).await;
    assert!(fresh.shows("198.51.100.27") && fresh.shows("New location"));

    for change in ["port", "protocol", "key"] {
        let pending = hold(&api.probes);
        dom.in_runtime(|| {
            let server = &mut store.view.write().servers[0];
            match change {
                "port" => server.port += 1,
                "protocol" => server.protocol = "other".into(),
                _ => server.key_tag += 1,
            }
        });
        settle(&mut dom, 6, 20).await;
        assert!(
            api.probes.borrow().is_empty() && !pending.is_closed(),
            "new probe for {change}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn disabling_geo_while_open_drops_a_held_lookup() {
    let api = fake();
    let pending = hold(&api.locations);
    let (mut dom, mut store) = detail(&api);
    settle(&mut dom, 6, 20).await;
    let resumed = hold(&api.locations);
    dom.in_runtime(|| store.view.write().geo_lookup_disabled = true);
    let changed = render(&mut dom).await;
    assert!(pending.is_closed(), "lookup dropped on opt-out");
    let off = dom.in_runtime(|| crate::lang::translate_now("ui.servers.detail.geoOff", &[]));
    assert!(changed.shows(&off));
    assert_eq!(
        api.locations.borrow().len(),
        1,
        "no geo call while disabled"
    );
    dom.in_runtime(|| store.view.write().geo_lookup_disabled = false);
    settle(&mut dom, 6, 20).await;
    assert!(api.locations.borrow().is_empty() && !resumed.is_closed());
    dom.in_runtime(|| store.detail.set(None));
    settle(&mut dom, 6, 20).await;
    assert!(resumed.is_closed(), "closing drops the new lookup too");
}

#[tokio::test(start_paused = true)]
async fn late_history_cannot_erase_a_completed_check() {
    let (mut dom, ctl, _) = mount();
    let api = fake();
    let (tx, rx) = oneshot::channel();
    api.pending_history.replace(Some(rx));
    dom.in_scope(ScopeId::APP, || ctl.load_history(api.clone(), "p".into()));
    settle(&mut dom, 4, 20).await;
    for id in ["first", "newest"] {
        let run = hold_live(&api);
        dom.in_scope(ScopeId::APP, || ctl.start(api.clone(), "p".into()));
        run.send(Ok(receipt(id))).unwrap();
        settle(&mut dom, 4, 20).await;
    }
    tx.send(Ok(vec![receipt("first"), receipt("old")])).unwrap();
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| {
        assert_eq!(ctl.result.peek().as_ref().unwrap().id, "newest");
        let history = ctl.history.peek();
        let ids = history.iter().map(|r| r.id.as_str()).collect::<Vec<_>>();
        assert_eq!(ids, ["newest", "first", "old"]);
    });
}

#[tokio::test(start_paused = true)]
async fn a_single_update_between_mount_and_first_poll_is_not_lost() {
    let api = fake();
    list_of(&api, &["s1"]);
    api.publish_on_mount.set(true);
    let (mut dom, actions) = mount_page(&api);
    settle(&mut dom, 6, 20).await;
    assert!(!api.publish_on_mount.get());
    dom.in_runtime(|| assert_eq!(actions.store.view.peek().servers[0].name, "During mount"));
}

#[tokio::test(start_paused = true)]
async fn old_single_or_bulk_ping_cannot_override_a_new_endpoint() {
    use crate::servers::present::PingState;
    for bulk in [false, true] {
        let api = fake();
        list_of(&api, &["s1"]);
        let (mut dom, actions) = mount_page(&api);
        let state = |dom: &VirtualDom| dom.in_runtime(|| actions.store.rows.peek()["s1"].ping);
        let old = hold(&api.pings);
        dom.in_runtime(|| {
            if bulk {
                actions.ping_all()
            } else {
                actions.ping_one("s1")
            }
        });
        settle(&mut dom, 6, 20).await;
        assert!(state(&dom).is_measuring());
        api.state
            .send_modify(|v| v.servers[0].host = "new.example.net".into());
        settle(&mut dom, 6, 20).await;
        assert_eq!(
            state(&dom),
            PingState::Unmeasured,
            "not measuring the replacement"
        );
        let new = hold(&api.pings);
        dom.in_runtime(|| actions.ping_one("s1"));
        settle(&mut dom, 6, 20).await;
        assert!(
            api.pings.borrow().is_empty(),
            "replacement can start its own ping"
        );
        old.send(Ok(Some(7))).unwrap();
        settle(&mut dom, 6, 20).await;
        assert!(
            state(&dom).is_measuring(),
            "old reply and cleanup leave the new ping alone"
        );
        new.send(Ok(Some(87))).unwrap();
        settle(&mut dom, 6, 20).await;
        assert_eq!(state(&dom), PingState::Done(Some(87)));
        api.state
            .send_modify(|v| v.servers[0].name = "new name".into());
        settle(&mut dom, 6, 20).await;
        assert_eq!(state(&dom), PingState::Done(Some(87)), "rename keeps ping");
        api.state.send_modify(|v| v.servers[0].key_tag += 1);
        settle(&mut dom, 6, 20).await;
        assert_eq!(
            state(&dom),
            PingState::Unmeasured,
            "key change drops old ping"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_pending_source_read_cannot_submit_old_text_even_from_a_retry() {
    let api = fake();
    let (mut dom, actions) = mount_page(&api);
    dom.in_runtime(|| {
        let mut add = actions.store.add;
        let mut f = add.write();
        f.input = "a prior draft".into();
        f.reading = true;
        drop(f);
        actions.add();
    });
    settle(&mut dom, 6, 20).await;
    assert_eq!(api.adds.get(), 0);
}

#[tokio::test(start_paused = true)]
async fn stopping_bulk_ping_keeps_an_independent_ping_and_restores_the_prior_measurement() {
    use crate::servers::present::PingState;
    let api = fake();
    list_of(&api, &["s1", "s2"]);
    let (mut dom, actions) = mount_page(&api);
    let first = hold(&api.pings);
    dom.in_runtime(|| actions.ping_one("s2"));
    first.send(Ok(Some(17))).unwrap();
    settle(&mut dom, 6, 20).await;
    let independent = hold(&api.pings);
    dom.in_runtime(|| actions.ping_one("s1"));
    settle(&mut dom, 6, 20).await;
    let bulk = hold(&api.pings);
    dom.in_runtime(|| actions.ping_all());
    settle(&mut dom, 6, 20).await;
    assert!(api.pings.borrow().is_empty());
    dom.in_runtime(|| actions.ping_all());
    settle(&mut dom, 6, 20).await;
    assert!(bulk.is_closed() && !independent.is_closed());
    dom.in_runtime(|| {
        let rows = actions.store.rows.peek();
        assert!(rows["s1"].ping.is_measuring());
        assert_eq!(rows["s2"].ping, PingState::Done(Some(17)));
    });
    independent.send(Ok(Some(42))).unwrap();
    settle(&mut dom, 6, 20).await;
    dom.in_runtime(|| {
        assert_eq!(
            actions.store.rows.peek()["s1"].ping,
            PingState::Done(Some(42))
        )
    });
}

#[tokio::test(start_paused = true)]
async fn late_header_save_does_not_clear_a_reopened_draft_for_the_same_group() {
    let api = fake();
    let (mut dom, actions) = mount_page(&api);
    let initial = hold(&api.headers);
    let fresh = hold(&api.headers);
    let mut request = actions.store.request;
    dom.in_runtime(|| {
        actions.open_request("g", "G");
        request.write().as_mut().unwrap().headers = "X-Panel: first".into();
        actions.save_headers(false);
    });
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| {
        request.set(None);
        actions.open_request("g", "G");
        request.write().as_mut().unwrap().headers = "X-Panel: second".into();
    });
    initial.send(Ok(vec!["X-Panel".into()])).unwrap();
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| {
        assert_eq!(request.peek().as_ref().unwrap().headers, "X-Panel: second");
        actions.save_headers(false);
    });
    settle(&mut dom, 4, 20).await;
    fresh.send(Ok(vec!["X-Panel".into()])).unwrap();
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| assert!(request.peek().as_ref().unwrap().headers.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn reopening_does_not_race_two_header_writes_for_one_group() {
    let api = fake();
    let (mut dom, actions) = mount_page(&api);
    let initial = hold(&api.headers);
    let _next = hold(&api.headers);
    let mut request = actions.store.request;
    dom.in_runtime(|| {
        actions.open_request("g", "G");
        actions.save_headers(true);
        request.set(None);
        actions.open_request("g", "G");
        request.write().as_mut().unwrap().headers = "X-Panel: second".into();
        actions.save_headers(false);
    });
    settle(&mut dom, 4, 20).await;
    assert_eq!(
        api.headers.borrow().len(),
        1,
        "only the first save was started"
    );
    initial
        .send(Err(AppError::new(ErrorKind::Network)))
        .unwrap();
    settle(&mut dom, 4, 20).await;
    dom.in_runtime(|| {
        let f = request.peek();
        let f = f.as_ref().unwrap();
        assert_eq!(f.headers, "X-Panel: second");
        assert!(!f.busy && f.error.is_none());
    });
}

fn batch_root() -> Element {
    let api = use_context::<Rc<dyn ServersApi>>();
    let toasts = crate::widgets::Toasts::use_provider();
    let mut store = crate::servers::page::use_store(api.as_ref());
    use_hook(|| store.batch_open.set(true));
    use_context_provider(|| Actions { store, api, toasts });
    rsx! { crate::servers::batch::BatchDialog {} }
}

#[tokio::test(start_paused = true)]
async fn an_open_comparison_discards_gone_disabled_and_placeholder_rows_before_start() {
    use crate::test_support::click;
    use dioxus::core::{AttributeValue, Mutation, Mutations};

    crate::test_locales::init_locales();
    dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
    let api = fake();
    list_of(&api, &["s1", "s2", "s3", "s4", "s5"]);
    api.state.send_modify(|v| v.loaded = true);
    let _hold = hold_batch(&api);
    let mut dom = VirtualDom::new(batch_root).with_root_context(api.clone() as Rc<dyn ServersApi>);
    let mut mount = Mutations::default();
    dom.rebuild(&mut mount);
    let start = mount
        .edits
        .iter()
        .find_map(|m| match m {
            Mutation::SetAttribute {
                id,
                name: "class",
                value: AttributeValue::Text(v),
                ..
            } if v.contains("is-primary") => Some(*id),
            _ => None,
        })
        .expect("start button");
    settle(&mut dom, 6, 20).await;
    api.state.send_modify(|v| {
        v.servers[1].enabled = false;
        v.servers[2].placeholder = true;
        v.servers[3].archived = Some(Archive {
            reason: ArchiveReason::User,
            at: 100,
            purge_at: 200,
        });
        v.servers.pop();
    });
    settle(&mut dom, 6, 20).await;
    click(&dom, start);
    settle(&mut dom, 6, 20).await;
    assert_eq!(&*api.batch_ids.borrow(), &["s1"]);
    assert_eq!(crate::servers::present::counts(&api.state.borrow()), (1, 4));
}

// AddDialog also mounts the native QR-on-screen toolbar on Windows.
// Its desktop context is absent in a VirtualDom-only test.
#[cfg(not(windows))]
#[tokio::test(start_paused = true)]
async fn stale_retry_on_add_does_not_enable_hwid_for_a_replacement() {
    use crate::servers::add::AddDialog;
    use crate::test_support::{attr, button, input};
    use crate::widgets::{Toasts, UiError};
    use dioxus::core::Mutations;

    fn root() -> Element {
        let api = use_context::<Rc<FakeApi>>();
        let mut store = crate::servers::page::use_store(api.as_ref());
        let toasts = Toasts::use_provider();
        use_context_provider(|| {
            store.add_open.set(true);
            let mut add = store.add.write();
            add.input = "https://panel.example/sub/hwid".into();
            add.error = Some(UiError {
                kind: ErrorKind::Validation,
                msg: vpnte_base::Msg::new("servers.fetch.hwidRequired"),
            });
            drop(add);
            Actions { store, api, toasts }
        });
        rsx! { AddDialog {} }
    }

    crate::test_locales::init_locales();
    dioxus::html::set_event_converter(Box::new(dioxus::html::SerializedHtmlEventConverter));
    let api = fake();
    let mut dom = VirtualDom::new(root).with_root_context(api.clone());
    let mut mount = Mutations::default();
    dom.rebuild(&mut mount);
    let retry = button(&dom, &mount, "ui.servers.add.hwidRetry");
    let field = attr(&dom, &mount, "placeholder", "servers.addPlaceholder");
    input(&dom, field, "https://other.example/new");
    click(&dom, retry);
    settle(&mut dom, 5, 10).await;
    assert_eq!(
        api.adds.get(),
        0,
        "stale button must not submit the edited draft"
    );
}
