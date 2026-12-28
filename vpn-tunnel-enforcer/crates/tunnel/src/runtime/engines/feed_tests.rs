use super::*;

/// The feed keeps the last config and forwards a core's lines until its output ends; a
/// subscriber taken before the core started sees every line of every core.
#[tokio::test]
async fn the_feed_forwards_lines_of_every_core_and_keeps_the_last_config() {
    let feed = EngineFeed::default();
    assert!(feed.last_config().is_none());
    let mut rx = feed.subscribe_lines();
    for (config, line) in [(&b"{\"a\":1}"[..], "first"), (&b"{\"b\":2}"[..], "second")] {
        let (core, core_rx) = broadcast::channel::<Arc<str>>(8);
        feed.attach(config, core_rx);
        core.send(Arc::from(line)).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("forwarded")
            .unwrap();
        assert_eq!(&*got, line);
        assert_eq!(feed.last_config().as_deref(), Some(config));
        // The core's output ended: its forwarder ends, the feed stays open.
        drop(core);
    }
    assert!(rx.try_recv().is_err());
}
