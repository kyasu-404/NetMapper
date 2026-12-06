use netmapper::{
    config::Config,
    discovery::{self, ScanControl},
    storage::Store,
    targets,
};
use std::time::Duration;

#[tokio::test]
async fn cancellation_from_frontend_saves_collected_targets() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.discovery.icmp_enabled = false;
    config
        .discovery
        .tcp_ports
        .insert(server.local_addr().unwrap().port());
    config.general.concurrency = 1;
    config.general.requests_per_second = 2;
    let targets = targets::expand(["127.0.0.0/29"], 16).unwrap();
    let mut store = Store::memory().unwrap();
    let control = ScanControl::default();
    let cancel = control.clone();
    let signal = tokio::spawn(async move {
        while cancel.progress().checked == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel.cancel();
    });
    let (id, cancelled) = tokio::time::timeout(
        Duration::from_secs(5),
        discovery::run_controlled(&mut store, &targets, config, None, &control),
    )
    .await
    .unwrap()
    .unwrap();
    signal.await.unwrap();
    let snapshot = store.snapshot(id, false, false).unwrap();
    assert!(cancelled);
    assert_eq!(snapshot.scan.status, "cancelled");
    assert!(snapshot.targets.iter().any(|target| target.responsive));
    assert!(snapshot.targets.len() < targets.addresses.len());
}
