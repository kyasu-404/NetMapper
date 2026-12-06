use async_snmp::{
    Agent, AuthProtocol, AuthoritativeEngine, Oid, PrivProtocol, Value, VarBind,
    handler::{BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext},
};
use serde_json::Value as Json;
use std::{collections::BTreeMap, convert::Infallible, fs, path::Path, process::Output, sync::Arc};
use tokio::process::Command;

const AUTH: &str = "fixture-v3-auth";
const COMMUNITY: &str = AUTH;
const PRIVACY: &str = "fixture-v3-privacy";

struct Mib(BTreeMap<Oid, Value>);

impl MibHandler for Mib {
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

fn mib(values: &[(&str, Value)]) -> Arc<Mib> {
    Arc::new(Mib(values
        .iter()
        .map(|(oid, value)| (oid.parse().unwrap(), value.clone()))
        .collect()))
}

fn octets(value: impl Into<bytes::Bytes>) -> Value {
    Value::OctetString(value.into())
}

#[tokio::test]
async fn cli_collects_snmp_v2c_and_v3_snapshots_and_exports_evidence() {
    let standard = mib(&[
        ("1.3.6.1.2.1.1.1.0", octets(AUTH)),
        (
            "1.3.6.1.2.1.1.2.0",
            Value::ObjectIdentifier("1.3.6.1.4.1.9.1.1".parse().unwrap()),
        ),
        ("1.3.6.1.2.1.1.3.0", Value::TimeTicks(100)),
        ("1.3.6.1.2.1.1.5.0", octets("switch-fixture")),
        ("1.3.6.1.2.1.2.2.1.2.7", octets("port7")),
        ("1.3.6.1.2.1.2.2.1.5.7", Value::Gauge32(u32::MAX)),
        ("1.3.6.1.2.1.31.1.1.1.1.7", octets("port7")),
        ("1.3.6.1.2.1.31.1.1.1.15.7", Value::Gauge32(10_000)),
        ("1.3.6.1.2.1.17.1.4.1.2.3", Value::Integer(7)),
        ("1.3.6.1.2.1.17.7.1.4.2.1.3.0.100", Value::Gauge32(42)),
        ("1.3.6.1.2.1.17.7.1.4.2.1.4.0.100", octets(&[0x20][..])),
        (
            "1.3.6.1.2.1.17.7.1.2.2.1.2.42.2.16.32.48.64.80",
            Value::Integer(3),
        ),
        (
            "1.3.6.1.2.1.17.7.1.2.2.1.3.42.2.16.32.48.64.80",
            Value::Integer(3),
        ),
        (
            "1.3.6.1.2.1.4.35.1.4.7.1.4.192.0.2.20",
            octets(&[2, 16, 32, 48, 64, 80][..]),
        ),
        ("1.3.6.1.2.1.4.35.1.6.7.1.4.192.0.2.20", Value::Integer(3)),
    ]);
    let lldp = mib(&[
        ("1.0.8802.1.1.2.1.3.1.0", Value::Integer(7)),
        ("1.0.8802.1.1.2.1.3.2.0", octets("test-chassis")),
        ("1.0.8802.1.1.2.1.3.6.0", octets(&[0x20][..])),
        ("1.0.8802.1.1.2.1.3.7.1.2.3", Value::Integer(5)),
        ("1.0.8802.1.1.2.1.3.7.1.3.3", octets("port7")),
        ("1.0.8802.1.1.2.1.4.1.1.4.0.3.8", Value::Integer(7)),
        ("1.0.8802.1.1.2.1.4.1.1.5.0.3.8", octets("neighbor-chassis")),
        ("1.0.8802.1.1.2.1.4.1.1.6.0.3.8", Value::Integer(5)),
        ("1.0.8802.1.1.2.1.4.1.1.7.0.3.8", octets("neighbor-port")),
        ("1.0.8802.1.1.2.1.4.1.1.9.0.3.8", octets("neighbor-fixture")),
        (
            "1.0.8802.1.1.2.1.4.2.1.3.0.3.8.1.4.192.0.2.90",
            Value::Integer(2),
        ),
    ]);
    let engine =
        AuthoritativeEngine::install(
            b"netmapper-test-agent".to_vec(),
            |_| Ok::<_, Infallible>(()),
        )
        .unwrap();
    let agent = Agent::builder()
        .bind("127.0.0.1:0")
        .community(COMMUNITY)
        .authoritative_engine(engine)
        .usm_user("test-reader", |user| {
            user.auth_priv(AuthProtocol::Sha256, AUTH, PrivProtocol::Aes128, PRIVACY)
        })
        .unwrap()
        .handler("1.3.6.1.2.1".parse().unwrap(), standard)
        .handler("1.0.8802".parse().unwrap(), lldp)
        .without_builtin_handlers()
        .allow_all_access()
        .spawn()
        .await
        .unwrap();
    let port = agent.bound_addresses()[0].local_addr.port();
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("config.toml");
    fs::write(
        &config,
        format!(
            r#"
[general]
default_timeout_ms = 300
retries = 0
log_level = "trace"
requests_per_second = 400

[discovery]
icmp_enabled = false
store_raw = true

[profiles.v2]
snmp_versions = ["v2c"]
port = {port}
community_env = "NETMAPPER_FIXTURE_COMMUNITY"
username = "test-reader"
auth_password_env = "NETMAPPER_FIXTURE_AUTH"
privacy_password_env = "NETMAPPER_FIXTURE_PRIVACY"

[profiles.v3]
snmp_versions = ["v3"]
port = {port}
community_env = "NETMAPPER_FIXTURE_COMMUNITY"
username = "test-reader"
auth_password_env = "NETMAPPER_FIXTURE_AUTH"
privacy_password_env = "NETMAPPER_FIXTURE_PRIVACY"

[profiles.wrong]
snmp_versions = ["v2c"]
port = {port}
community_env = "NETMAPPER_FIXTURE_WRONG"
"#
        ),
    )
    .unwrap();
    cli(&config, &["init"]).await;
    let original = fs::read(&config).unwrap();
    cli(&config, &["init"]).await;
    assert_eq!(fs::read(&config).unwrap(), original);

    for profile in ["v2", "v3"] {
        let output = cli(
            &config,
            &[
                "scan",
                "--target",
                "127.0.0.1",
                "--seed",
                "127.0.0.2",
                "--profile",
                profile,
            ],
        )
        .await;
        assert!(String::from_utf8_lossy(&output.stdout).contains("SNMP: 1"));
        let output = cli(&config, &["topology", "--format", "json"]).await;
        let snapshot: Json = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(snapshot["schema_version"], 1);
        assert_eq!(snapshot["targets"].as_array().unwrap().len(), 2);
        let switch = &snapshot["devices"][0];
        assert_eq!(switch["label"], "switch-fixture");
        assert_eq!(
            switch["asset"]["interfaces"][0]["speed_bps"],
            10_000_000_000_u64
        );
        assert!(
            snapshot["links"]
                .as_array()
                .unwrap()
                .iter()
                .any(|link| link["kind"] == "inferred"
                    && link["a"]["interface"] == 7
                    && link["vlans"][0] == 100)
        );
        let unknown = snapshot["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["label"] == "neighbor-fixture")
            .unwrap();
        assert_eq!(unknown["addresses"][0], "192.0.2.90");
    }

    let delta = cli(&config, &["diff", "--latest", "--json"]).await;
    let delta: Json = serde_json::from_slice(&delta.stdout).unwrap();
    assert_eq!(delta["changed_devices"], serde_json::json!({}));
    assert_eq!(delta["changed_links"], serde_json::json!([]));

    let json = work.path().join("snapshot.json");
    cli(
        &config,
        &[
            "export",
            "--format",
            "json",
            "--include-raw",
            "--output",
            json.to_str().unwrap(),
        ],
    )
    .await;
    let document = fs::read_to_string(json).unwrap();
    assert!(document.contains("redacted"));
    for secret in [COMMUNITY, AUTH, PRIVACY] {
        assert!(!document.contains(secret));
    }
    let dot = cli(&config, &["topology", "--format", "dot"]).await;
    assert!(String::from_utf8_lossy(&dot.stdout).contains("style=dashed"));
    for table in ["devices", "interfaces", "links"] {
        let file = work.path().join(format!("{table}.csv"));
        cli(
            &config,
            &[
                "export",
                "--format",
                "csv",
                "--table",
                table,
                "--output",
                file.to_str().unwrap(),
            ],
        )
        .await;
        assert!(
            csv::Reader::from_path(file)
                .unwrap()
                .records()
                .all(|row| row.is_ok())
        );
    }
    cli(
        &config,
        &["scan", "--target", "127.0.0.1", "--profile", "wrong"],
    )
    .await;
    let output = cli(&config, &["doctor"]).await;
    let output = String::from_utf8_lossy(&output.stdout);
    assert!(output.contains("SNMP: 0") && output.contains("Timeout"));
    // The desktop worker supplies credentials directly. The variables used by
    // the CLI above were scoped to its child processes.
    let settings = netmapper::config::Config::load(&config).unwrap();
    let profile = settings.profiles["v3"].clone();
    let credentials = netmapper::snmp::Credentials {
        authentication: AUTH.to_owned().into(),
        privacy: PRIVACY.to_owned().into(),
        ..Default::default()
    };
    let plan = netmapper::targets::expand(["127.0.0.1"], 1).unwrap();
    let mut store = netmapper::storage::Store::memory().unwrap();
    let (scan, cancelled) = netmapper::discovery::run_controlled(
        &mut store,
        &plan,
        settings,
        Some((&profile, &credentials)),
        &Default::default(),
    )
    .await
    .unwrap();
    assert!(!cancelled);
    let snapshot = store.snapshot(scan, true, false).unwrap();
    assert!(snapshot.targets[0].snmp);
    let json = serde_json::to_string(&snapshot).unwrap();
    assert!(json.contains("redacted"));
    assert!(!json.contains(AUTH) && !json.contains(PRIVACY));
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn dry_run_uses_the_targets_file_without_opening_a_database() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("config.toml");
    fs::write(&config, netmapper::config::EXAMPLE).unwrap();
    let targets = work.path().join("targets.txt");
    fs::write(&targets, "\u{feff}192.0.2.4/31 # switch pair\n192.0.2.4\n").unwrap();
    let output = cli(
        &config,
        &[
            "scan",
            "--dry-run",
            "--targets-file",
            targets.to_str().unwrap(),
        ],
    )
    .await;
    assert!(String::from_utf8_lossy(&output.stderr).contains("2 target(s)"));
    assert!(!work.path().join("netmapper.db").exists());
}

async fn cli(config: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_netmapper"));
    command
        .arg("--config")
        .arg(config)
        .args(args)
        .kill_on_drop(true);
    command
        .env("NETMAPPER_FIXTURE_COMMUNITY", COMMUNITY)
        .env("NETMAPPER_FIXTURE_AUTH", AUTH)
        .env("NETMAPPER_FIXTURE_PRIVACY", PRIVACY)
        .env("NETMAPPER_FIXTURE_WRONG", "fixture-wrong-community");
    let output = tokio::time::timeout(std::time::Duration::from_secs(30), command.output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in [COMMUNITY, AUTH, PRIVACY, "fixture-wrong-community"] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
    output
}
