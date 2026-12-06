use async_snmp::{
    Agent, Oid, Value, VarBind,
    handler::{BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext},
};
use netmapper::{
    config::{AuthAlgorithm, Config, Profile, SecurityLevel, Version},
    control::Rate,
    discovery,
    export::{self, CsvTable, Format},
    model::{Asset, Confidence, Evidence, Interface, LinkKind, Observation, PortId},
    snmp::Credentials,
    storage::Store,
    targets,
    topology::build,
};
use std::{collections::BTreeMap, fs, net::IpAddr, sync::Arc};

#[test]
fn oversized_utf8_targets_file_reports_size_limit_not_utf8_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.txt");
    // Fill with 2-byte UTF-8 Cyrillic characters starting at offset 0:
    // take(8_388_609) cuts an odd number of bytes right through the middle of a 2-byte char.
    let mut data = Vec::with_capacity(8 * 1024 * 1024 + 16);
    let chunk = "а".repeat(1024);
    while data.len() <= 8 * 1024 * 1024 + 4 {
        data.extend_from_slice(chunk.as_bytes());
    }
    fs::write(&path, &data).unwrap();

    let mut total = 0;
    let err = targets::input_file(&path, &mut total).unwrap_err();
    assert!(
        err.to_string().contains("exceed 8 MiB"),
        "expected size limit error, got: {err:#}"
    );
}

#[test]
fn rate_limiter_handles_zero_rate_without_panicking() {
    let _rate = Rate::new(0, 1);
}

#[test]
fn merge_aliases_merges_snmp_device_without_lldp_chassis_by_serial_or_mac() {
    let mut a = Asset::for_ip("192.0.2.1".parse().unwrap());
    a.snmp = true;
    a.responsive = true;
    a.addresses = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    a.system.vendor = Some("Cisco".into());
    a.system.serial = Some("SN12345".into());
    a.interfaces.push(Interface {
        index: 1,
        mac: Some("02:11:22:33:44:55".into()),
        ..Default::default()
    });

    let mut b = Asset::for_ip("192.0.2.2".parse().unwrap());
    b.snmp = true;
    b.responsive = true;
    b.tcp_open = vec![443];
    b.addresses = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    b.system.vendor = Some("Cisco".into());
    b.system.serial = Some("SN12345".into());
    b.interfaces.push(Interface {
        index: 1,
        mac: Some("02:11:22:33:44:55".into()),
        ..Default::default()
    });

    let graph = build(vec![a, b], &[]);
    assert_eq!(
        graph.devices.len(),
        1,
        "two IPs of the same router without LLDP chassis must merge into one device"
    );
    assert_eq!(
        graph.devices[0].asset.as_ref().unwrap().tcp_open,
        vec![443],
        "merged alias should preserve discovered TCP ports"
    );
}

#[test]
fn aggregate_lldp_link_is_logical_regardless_of_device_order() {
    let mut a = Asset::for_ip("192.0.2.1".parse().unwrap());
    a.snmp = true;
    a.responsive = true;
    a.chassis = Some(netmapper::model::Chassis {
        subtype: 7,
        id: "dev-a".into(),
    });
    // Device A does NOT know B's interface is an aggregate (ifType 161).
    a.evidence.push(Evidence {
        observed_at: 10,
        data: Observation::Lldp {
            local_number: 1,
            local_port: Some(PortId {
                subtype: 5,
                id: "eth1".into(),
            }),
            remote_chassis: Some(netmapper::model::Chassis {
                subtype: 7,
                id: "dev-b".into(),
            }),
            remote_port: Some(PortId {
                subtype: 5,
                id: "po1".into(),
            }),
            management_ips: vec![],
            name: None,
            description: None,
            port_description: None,
            capabilities: None,
            interface: Some(1),
            time_mark: 0,
            remote_index: 1,
        },
    });
    a.interfaces.push(Interface {
        index: 1,
        name: Some("eth1".into()),
        kind: Some(6),
        ..Default::default()
    });

    let mut b = Asset::for_ip("192.0.2.2".parse().unwrap());
    b.snmp = true;
    b.responsive = true;
    b.chassis = Some(netmapper::model::Chassis {
        subtype: 7,
        id: "dev-b".into(),
    });
    // Interface 10 is ieee8023adLag (ifType 161), without matching name so A's resolve_remote_port returns None,
    // while B's own LLDP observation carries interface: Some(10).
    b.interfaces.push(Interface {
        index: 10,
        name: Some("Port-channel1".into()),
        kind: Some(161),
        ..Default::default()
    });
    b.evidence.push(Evidence {
        observed_at: 10,
        data: Observation::Lldp {
            local_number: 10,
            local_port: Some(PortId {
                subtype: 5,
                id: "po1".into(),
            }),
            remote_chassis: Some(netmapper::model::Chassis {
                subtype: 7,
                id: "dev-a".into(),
            }),
            remote_port: Some(PortId {
                subtype: 5,
                id: "eth1".into(),
            }),
            management_ips: vec![],
            name: None,
            description: None,
            port_description: None,
            capabilities: None,
            interface: Some(10),
            time_mark: 0,
            remote_index: 1,
        },
    });

    let graph = build(vec![a, b], &[]);
    assert_eq!(graph.links.len(), 1);
    assert_eq!(
        graph.links[0].kind,
        LinkKind::Logical,
        "link involving a LAG interface must be Logical even when the other peer is processed first"
    );
    assert_ne!(graph.links[0].confidence, Confidence::Confirmed);
}

#[test]
fn store_enables_wal_and_recovers_interrupted_scans() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let mut store = Store::open(&db_path, true).unwrap();

    // Verify WAL journal mode is enabled on disk-backed databases.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");

    // Start a scan and simulate a crash before finish().
    let plan = targets::expand(["192.0.2.10"], 16).unwrap();
    let scan_id = store.start(&plan).unwrap();
    let mut asset = Asset::for_ip("192.0.2.10".parse::<IpAddr>().unwrap());
    asset.responsive = true;
    store
        .save_targets(
            scan_id,
            &[netmapper::storage::Collected { asset, raw: vec![] }],
        )
        .unwrap();

    // Recover interrupted running scans.
    let recovered = store.recover_interrupted().unwrap();
    assert_eq!(recovered, vec![scan_id]);

    let snapshot = store.snapshot(scan_id, false, false).unwrap();
    assert_eq!(snapshot.scan.status, "cancelled");
    assert_eq!(snapshot.graph.devices.len(), 1);
}

#[test]
fn store_annotations_and_export_escaping_and_config_validation() {
    let mut store = Store::memory().unwrap();
    let plan = targets::expand(["192.0.2.1", "192.0.2.2"], 16).unwrap();
    let id = store.start(&plan).unwrap();
    let mut a = Asset::for_ip("192.0.2.1".parse().unwrap());
    a.responsive = true;
    a.system.name = Some("=CMD|evil".into());
    let mut b = Asset::for_ip("192.0.2.2".parse().unwrap());
    b.responsive = true;
    b.system.name = Some("switch \"core\"\nfloor2".into());
    store
        .save_targets(
            id,
            &[
                netmapper::storage::Collected {
                    asset: a,
                    raw: vec![],
                },
                netmapper::storage::Collected {
                    asset: b,
                    raw: vec![],
                },
            ],
        )
        .unwrap();
    store.finish(id, false).unwrap();

    let snap = store.snapshot(id, false, false).unwrap();
    let id_a = snap.graph.devices[0].id.clone();
    let id_b = snap.graph.devices[1].id.clone();
    store
        .annotate(&id_a, None, Some("switch"), Some("+note"))
        .unwrap();
    store
        .manual_link(&id_a, &id_b, Some("patch panel"), false)
        .unwrap();

    let annotated = store.snapshot(id, false, true).unwrap();
    assert_eq!(annotated.graph.devices[0].kind.as_deref(), Some("switch"));
    assert_eq!(annotated.graph.devices[0].notes.as_deref(), Some("+note"));
    assert_eq!(annotated.graph.links.len(), 1);
    assert_eq!(annotated.graph.links[0].kind, LinkKind::Manual);

    // CSV formula escaping
    let mut csv_buf = Vec::new();
    export::csv(&mut csv_buf, &annotated, CsvTable::Devices).unwrap();
    let csv_text = String::from_utf8(csv_buf).unwrap();
    assert!(csv_text.contains("'=CMD|evil"));
    assert!(csv_text.contains("'+note"));

    // DOT escaping
    let mut dot_buf = Vec::new();
    export::dot(&mut dot_buf, &annotated).unwrap();
    let dot_text = String::from_utf8(dot_buf).unwrap();
    assert!(dot_text.contains(r#"switch \"core\"\nfloor2"#));

    // Export noclobber
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("snap.json");
    export::file(&out, &annotated, Format::Json, CsvTable::Devices).unwrap();
    assert!(export::file(&out, &annotated, Format::Json, CsvTable::Devices).is_err());

    // Config validation edge cases
    let mut cfg = Config::default();
    cfg.general.requests_per_second = 0;
    assert!(cfg.validate().is_err());
    cfg.general.requests_per_second = 10;
    cfg.discovery.tcp_ports.insert(0);
    assert!(cfg.validate().is_err());
}

struct SimpleMib(BTreeMap<Oid, Value>);

impl MibHandler for SimpleMib {
    fn get<'a>(
        &'a self,
        _: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            Ok(self
                .0
                .get(oid)
                .cloned()
                .map_or(GetResult::NoSuchInstance, GetResult::Value))
        })
    }

    fn get_next<'a>(
        &'a self,
        _: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            Ok(self
                .0
                .range((std::ops::Bound::Excluded(oid), std::ops::Bound::Unbounded))
                .next()
                .map_or(GetNextResult::EndOfMibView, |(oid, value)| {
                    GetNextResult::Value(VarBind::new(oid.clone(), value.clone()))
                }))
        })
    }
}

#[tokio::test]
async fn snmp_version_fallback_clears_transient_failure_from_first_version() {
    let mib = Arc::new(SimpleMib(BTreeMap::from([
        (
            "1.3.6.1.2.1.1.1.0".parse().unwrap(),
            Value::OctetString(bytes::Bytes::from_static(b"v2c-only switch")),
        ),
        (
            "1.3.6.1.2.1.1.2.0".parse().unwrap(),
            Value::ObjectIdentifier("1.3.6.1.4.1.9.1.1".parse().unwrap()),
        ),
        ("1.3.6.1.2.1.1.3.0".parse().unwrap(), Value::TimeTicks(100)),
        (
            "1.3.6.1.2.1.1.5.0".parse().unwrap(),
            Value::OctetString(bytes::Bytes::from_static(b"v2c-switch")),
        ),
    ])));
    // Agent configured ONLY with v2c community (no USM engine) -> v3 times out, v2c succeeds.
    let agent = Agent::builder()
        .bind("127.0.0.1:0")
        .community("ro-test")
        .handler("1.3.6.1.2.1".parse().unwrap(), mib)
        .without_builtin_handlers()
        .allow_all_access()
        .spawn()
        .await
        .unwrap();
    let port = agent.bound_addresses()[0].local_addr.port();

    let mut config = Config::default();
    config.general.default_timeout_ms = 200;
    config.general.retries = 0;
    config.discovery.icmp_enabled = false;
    let profile = Profile {
        snmp_versions: vec![Version::V3, Version::V2c],
        port,
        community_env: None,
        username: Some("reader".into()),
        auth_password_env: None,
        privacy_password_env: None,
        security_level: SecurityLevel::AuthPriv,
        auth_protocol: AuthAlgorithm::Sha256,
    };
    let creds = Credentials {
        community: "ro-test".to_owned().into(),
        authentication: "auth-password-123".to_owned().into(),
        privacy: "priv-password-123".to_owned().into(),
    };
    let plan = targets::expand(["127.0.0.1"], 1).unwrap();
    let mut store = Store::memory().unwrap();
    let (scan, _) = discovery::run_controlled(
        &mut store,
        &plan,
        config,
        Some((&profile, &creds)),
        &Default::default(),
    )
    .await
    .unwrap();
    agent.shutdown().await.unwrap();

    let snapshot = store.snapshot(scan, false, false).unwrap();
    assert!(snapshot.targets[0].snmp);
    assert!(
        !snapshot.targets[0]
            .issues
            .iter()
            .any(|i| i.scope == "SNMP system"),
        "stale SNMP system failure from fallback version should not remain: {:?}",
        snapshot.targets[0].issues
    );
}
