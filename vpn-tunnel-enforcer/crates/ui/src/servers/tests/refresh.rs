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
