use crate::{
    inventory::Raw,
    model::*,
    targets::{TargetPlan, subnet_range},
    topology,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::Path,
    time::Duration,
};

const SCHEMA_VERSION: i64 = 1;

pub struct Store(Connection);

#[derive(Clone, Debug, Serialize)]
pub struct Scan {
    pub id: i64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub status: String,
    pub target_count: usize,
    pub inputs: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetSummary {
    pub ip: IpAddr,
    pub responsive: bool,
    pub snmp: bool,
    pub icmp: Option<bool>,
    pub tcp_open: Vec<u16>,
    pub issues: Vec<Issue>,
}

impl From<&Asset> for TargetSummary {
    fn from(asset: &Asset) -> Self {
        Self {
            ip: asset.polled_ip,
            responsive: asset.responsive,
            snmp: asset.snmp,
            icmp: asset.icmp,
            tcp_open: asset.tcp_open.clone(),
            issues: asset.issues.clone(),
        }
    }
}

pub struct Collected {
    pub asset: Asset,
    pub raw: Vec<Raw>,
}

#[derive(Serialize)]
pub struct RawObservation {
    pub ip: IpAddr,
    #[serde(flatten)]
    pub raw: Raw,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub schema_version: i64,
    pub scan: Scan,
    pub targets: Vec<TargetSummary>,
    #[serde(flatten)]
    pub graph: Graph,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_observations: Option<Vec<RawObservation>>,
}

impl Store {
    pub fn open(path: &Path, create: bool) -> Result<Self> {
        if create && let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if create {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let db = Connection::open_with_flags(path, flags).with_context(|| {
            if !create && !path.exists() {
                format!(
                    "cannot open database {} (create it with netmapper init)",
                    path.display()
                )
            } else {
                format!("cannot open database {}", path.display())
            }
        })?;
        Self::configure(db)
    }

    pub fn memory() -> Result<Self> {
        Self::configure(Connection::open_in_memory()?)
    }

    fn configure(mut db: Connection) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        let _: String = db.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            version <= SCHEMA_VERSION,
            "database schema version {version} is newer than supported"
        );
        if version == 0 {
            let existing: u64 = tx.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?;
            ensure!(
                existing == 0,
                "database already contains a different application's schema"
            );
            tx.execute_batch(include_str!("schema.sql"))?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(Self(db))
    }

    pub fn start(&self, plan: &TargetPlan) -> Result<i64> {
        self.0.execute(
            "INSERT INTO scan_runs (started_at,status,target_count,inputs,networks) VALUES (?1,'running',?2,?3,?4)",
            params![now(), plan.addresses.len(), json(&plan.inputs)?, json(&plan.networks)?],
        )?;
        Ok(self.0.last_insert_rowid())
    }

    pub fn save_targets(&mut self, scan: i64, data: &[Collected]) -> Result<()> {
        let tx = self.0.transaction()?;
        active(&tx, scan)?;
        {
            let mut save_target = tx.prepare(
                "INSERT INTO target_results (scan_id,ip,summary,staged_inventory) VALUES (?1,?2,?3,?4)",
            )?;
            let mut save_raw = tx.prepare("INSERT INTO raw_observations VALUES (?1,?2,?3,?4)")?;
            for record in data {
                let ip = record.asset.polled_ip.to_string();
                let staged = record
                    .asset
                    .responsive
                    .then(|| json(&record.asset))
                    .transpose()?;
                save_target.execute(params![
                    scan,
                    ip,
                    json(&TargetSummary::from(&record.asset))?,
                    staged
                ])?;
                for (ordinal, item) in record.raw.iter().enumerate() {
                    save_raw.execute(params![scan, ip, ordinal, json(item)?])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn finish(&mut self, scan: i64, cancelled: bool) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        active(&tx, scan)?;
        let networks: String = tx.query_row(
            "SELECT networks FROM scan_runs WHERE id=?1",
            [scan],
            |row| row.get(0),
        )?;
        let networks: BTreeSet<String> = serde_json::from_str(&networks)?;
        let previous = identity_history(&tx, scan)?;
        let assets = read_json(
            &tx,
            "SELECT staged_inventory FROM target_results WHERE scan_id=?1 AND staged_inventory IS NOT NULL",
            [scan],
        )?;
        let mut graph = topology::build(assets, &previous);
        add_networks(&mut graph, networks);
        save_graph(&tx, scan, &mut graph)?;
        tx.execute(
            "UPDATE target_results SET staged_inventory=NULL WHERE scan_id=?1",
            [scan],
        )?;
        let status = if cancelled { "cancelled" } else { "complete" };
        tx.execute(
            "UPDATE scan_runs SET status=?2,finished_at=?3,warnings=?4 WHERE id=?1",
            params![scan, status, now(), json(&graph.warnings)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn recover_interrupted(&mut self) -> Result<Vec<i64>> {
        let ids: Vec<i64> = {
            let mut query = self
                .0
                .prepare("SELECT id FROM scan_runs WHERE status='running' ORDER BY id")?;
            let rows = query.query_map([], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for &id in &ids {
            self.finish(id, true)?;
        }
        Ok(ids)
    }

    pub fn latest(&self) -> Result<i64> {
        self.0
            .query_row(
                "SELECT max(id) FROM scan_runs WHERE status!='running'",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?
            .context("no completed or cancelled scans; run netmapper scan")
    }

    pub fn latest_pair(&self) -> Result<(i64, i64)> {
        let mut rows = self
            .0
            .prepare("SELECT id FROM scan_runs WHERE status='complete' ORDER BY id DESC LIMIT 2")?;
        let ids = rows
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        ensure!(
            ids.len() == 2,
            "comparing latest scans requires two complete scans"
        );
        Ok((ids[1], ids[0]))
    }

    pub fn scan_list(&self) -> Result<Vec<Scan>> {
        let mut query = self.0.prepare("SELECT id,started_at,finished_at,status,target_count,inputs FROM scan_runs ORDER BY id DESC")?;
        let mut rows = query.query([])?;
        let mut output = Vec::new();
        while let Some(row) = rows.next()? {
            output.push(read_scan(row)?);
        }
        Ok(output)
    }

    pub fn snapshot(&self, id: i64, raw: bool, annotated: bool) -> Result<Snapshot> {
        let mut query = self.0.prepare("SELECT id,started_at,finished_at,status,target_count,inputs,warnings FROM scan_runs WHERE id=?1")?;
        let mut rows = query.query([id])?;
        let row = rows.next()?.context("scan ID does not exist")?;
        let scan = read_scan(row)?;
        ensure!(scan.status != "running", "scan {id} has not been finalized");
        let warnings: String = row.get(6)?;
        let devices = read_json(
            &self.0,
            "SELECT details FROM devices WHERE scan_id=?1 ORDER BY id",
            [id],
        )?;
        let mut devices: BTreeMap<String, Device> = devices
            .into_iter()
            .map(|d: Device| (d.id.clone(), d))
            .collect();
        load_children(&self.0, id, &mut devices)?;
        let mut graph = Graph {
            devices: devices.into_values().collect(),
            links: read_json(
                &self.0,
                "SELECT details FROM topology_edges WHERE scan_id=?1 ORDER BY edge_key",
                [id],
            )?,
            networks: read_json(
                &self.0,
                "SELECT details FROM networks WHERE scan_id=?1 ORDER BY id",
                [id],
            )?,
            warnings: serde_json::from_str(&warnings)?,
        };
        if annotated {
            self.overlay(&mut graph)?;
        }
        let targets = read_json(
            &self.0,
            "SELECT summary FROM target_results WHERE scan_id=?1 ORDER BY ip",
            [id],
        )?;
        let raw_observations = raw.then(|| self.raw(id)).transpose()?;
        Ok(Snapshot {
            schema_version: SCHEMA_VERSION,
            scan,
            targets,
            graph,
            raw_observations,
        })
    }

    fn raw(&self, scan: i64) -> Result<Vec<RawObservation>> {
        let mut query = self.0.prepare(
            "SELECT ip,details FROM raw_observations WHERE scan_id=?1 ORDER BY ip,ordinal",
        )?;
        let mut rows = query.query([scan])?;
        let mut output = Vec::new();
        while let Some(row) = rows.next()? {
            let ip: String = row.get(0)?;
            let data: String = row.get(1)?;
            output.push(RawObservation {
                ip: ip.parse()?,
                raw: serde_json::from_str(&data)?,
            });
        }
        Ok(output)
    }

    pub fn annotate(
        &self,
        device: &str,
        label: Option<&str>,
        kind: Option<&str>,
        notes: Option<&str>,
    ) -> Result<()> {
        self.require_device(device)?;
        self.0.execute(
            "INSERT INTO manual_annotations VALUES (?1,?2,?3,?4)
             ON CONFLICT(device_id) DO UPDATE SET label=coalesce(excluded.label,label),
             kind=coalesce(excluded.kind,kind),notes=coalesce(excluded.notes,notes)",
            params![device, label, kind, notes],
        )?;
        Ok(())
    }

    pub fn manual_link(&self, a: &str, b: &str, notes: Option<&str>, remove: bool) -> Result<()> {
        ensure!(a != b, "a link needs two different device IDs");
        self.require_device(a)?;
        self.require_device(b)?;
        let (a, b) = if a < b { (a, b) } else { (b, a) };
        if remove {
            self.0.execute(
                "DELETE FROM manual_links WHERE a=?1 AND b=?2",
                params![a, b],
            )?;
        } else {
            self.0.execute(
                "INSERT INTO manual_links VALUES (?1,?2,?3,?4)
                 ON CONFLICT(a,b) DO UPDATE SET notes=excluded.notes",
                params![a, b, now(), notes],
            )?;
        }
        Ok(())
    }

    fn require_device(&self, id: &str) -> Result<()> {
        let exists = self
            .0
            .query_row(
                "SELECT 1 FROM devices WHERE id=?1 LIMIT 1",
                [id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        ensure!(exists, "unknown device ID: {id}");
        Ok(())
    }

    fn overlay(&self, graph: &mut Graph) -> Result<()> {
        let mut query = self
            .0
            .prepare("SELECT device_id,label,kind,notes FROM manual_annotations")?;
        let mut rows = query.query([])?;
        let mut devices: BTreeMap<_, _> = graph
            .devices
            .iter_mut()
            .map(|d| (d.id.clone(), d))
            .collect();
        while let Some(row) = rows.next()? {
            if let Some(device) = devices.get_mut(&row.get::<_, String>(0)?) {
                if let Some(label) = row.get::<_, Option<String>>(1)?.filter(|s| !s.is_empty()) {
                    device.label = label;
                }
                if let Some(kind) = row.get::<_, Option<String>>(2)?.filter(|s| !s.is_empty()) {
                    device.kind = Some(kind);
                }
                device.notes = row.get::<_, Option<String>>(3)?.filter(|s| !s.is_empty());
            }
        }
        let mut query = self
            .0
            .prepare("SELECT a,b,observed_at,notes FROM manual_links ORDER BY a,b")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let a: String = row.get(0)?;
            let b: String = row.get(1)?;
            if devices.contains_key(&a) && devices.contains_key(&b) {
                let at = row.get(2)?;
                let notes: Option<String> = row.get(3)?;
                graph.links.push(Link {
                    sources: vec![Source {
                        protocol: "manual".into(),
                        device: a.clone(),
                        detail: notes.unwrap_or_default(),
                    }],
                    a: Endpoint {
                        device: a,
                        port: None,
                        interface: None,
                    },
                    b: Endpoint {
                        device: b,
                        port: None,
                        interface: None,
                    },
                    kind: LinkKind::Manual,
                    confidence: Confidence::Manual,
                    vlans: vec![],
                    first_seen: at,
                    last_seen: at,
                    conflict: false,
                    current: true,
                });
            }
        }
        Ok(())
    }
}

fn active(db: &Connection, scan: i64) -> Result<()> {
    let active = db
        .query_row(
            "SELECT 1 FROM scan_runs WHERE id=?1 AND status='running'",
            [scan],
            |_| Ok(()),
        )
        .optional()?;
    ensure!(active.is_some(), "scan {scan} is not active");
    Ok(())
}

fn read_scan(row: &rusqlite::Row<'_>) -> Result<Scan> {
    let inputs: String = row.get(5)?;
    Ok(Scan {
        id: row.get(0)?,
        started_at: row.get(1)?,
        finished_at: row.get(2)?,
        status: row.get(3)?,
        target_count: row.get(4)?,
        inputs: serde_json::from_str(&inputs)?,
    })
}

fn identity_history(db: &Connection, before: i64) -> Result<Vec<Device>> {
    let mut statement = db.prepare(
        "WITH latest AS (
            SELECT d.id,d.scan_id,d.details, row_number() OVER (PARTITION BY d.id ORDER BY d.scan_id DESC) AS position
            FROM devices d JOIN scan_runs s ON s.id=d.scan_id WHERE d.scan_id < ?1 AND s.status='complete'
         ) SELECT id,details FROM latest WHERE position=1 ORDER BY id",
    )?;
    let mut rows = statement.query([before])?;
    let mut devices = BTreeMap::<String, Device>::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let details: String = row.get(1)?;
        let device: Device = serde_json::from_str(&details)?;
        if device.asset.is_some() {
            devices.insert(id, device);
        }
    }
    if devices.is_empty() {
        return Ok(vec![]);
    }
    let mut interface_query = db.prepare(
        "WITH latest AS (
            SELECT d.id,d.scan_id, row_number() OVER (PARTITION BY d.id ORDER BY d.scan_id DESC) AS position
            FROM devices d JOIN scan_runs s ON s.id=d.scan_id WHERE d.scan_id < ?1 AND s.status='complete'
         )
         SELECT i.device_id,i.details
         FROM interfaces i
         JOIN latest l ON l.scan_id=i.scan_id AND l.id=i.device_id
         WHERE l.position=1
         ORDER BY i.device_id,i.if_index",
    )?;
    let mut rows = interface_query.query([before])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let details: String = row.get(1)?;
        if let Some(asset) = devices.get_mut(&id).and_then(|d| d.asset.as_mut()) {
            asset.interfaces.push(serde_json::from_str(&details)?);
        }
    }
    Ok(devices.into_values().collect())
}

fn load_children(db: &Connection, scan: i64, devices: &mut BTreeMap<String, Device>) -> Result<()> {
    for (table, order) in [
        ("interfaces", "if_index"),
        ("vlans", "vlan_id"),
        ("observations", "ordinal"),
    ] {
        let sql = format!(
            "SELECT device_id,details FROM {table} WHERE scan_id=?1 ORDER BY device_id,{order}"
        );
        let mut statement = db.prepare(&sql)?;
        let mut rows = statement.query([scan])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let data: String = row.get(1)?;
            let asset = devices
                .get_mut(&id)
                .and_then(|device| device.asset.as_mut())
                .context("inventory row has no corresponding device")?;
            match table {
                "interfaces" => asset.interfaces.push(serde_json::from_str(&data)?),
                "vlans" => asset.vlans.push(serde_json::from_str(&data)?),
                _ => asset.evidence.push(serde_json::from_str(&data)?),
            }
        }
    }
    Ok(())
}

fn save_graph(tx: &Transaction<'_>, scan: i64, graph: &mut Graph) -> Result<()> {
    let mut save_device = tx.prepare("INSERT INTO devices VALUES (?1,?2,?3)")?;
    let mut save_id = tx.prepare("INSERT OR IGNORE INTO device_identifiers VALUES (?1,?2,?3)")?;
    let mut save_ip = tx.prepare("INSERT INTO ip_addresses VALUES (?1,?2,?3)")?;
    let mut save_if = tx.prepare("INSERT INTO interfaces VALUES (?1,?2,?3,?4)")?;
    let mut save_vlan = tx.prepare("INSERT INTO vlans VALUES (?1,?2,?3,?4)")?;
    let mut save_evidence = tx.prepare("INSERT INTO observations VALUES (?1,?2,?3,?4,?5)")?;
    for device in &mut graph.devices {
        let (identifiers, interfaces, vlans, evidence) = device
            .asset
            .as_mut()
            .map(|asset| {
                (
                    topology::identifiers(asset),
                    std::mem::take(&mut asset.interfaces),
                    std::mem::take(&mut asset.vlans),
                    std::mem::take(&mut asset.evidence),
                )
            })
            .unwrap_or_default();
        save_device.execute(params![scan, device.id, json(device)?])?;
        for id in identifiers {
            save_id.execute(params![scan, device.id, id])?;
        }
        for ip in &device.addresses {
            save_ip.execute(params![scan, device.id, ip.to_string()])?;
        }
        for iface in interfaces {
            save_if.execute(params![scan, device.id, iface.index, json(&iface)?])?;
        }
        for vlan in vlans {
            save_vlan.execute(params![scan, device.id, vlan.id, json(&vlan)?])?;
        }
        for (ordinal, evidence) in evidence.iter().enumerate() {
            let source = match evidence.data {
                Observation::Lldp { .. } => "lldp",
                Observation::Fdb { .. } => "fdb",
                Observation::Neighbor { .. } => "neighbor",
            };
            save_evidence.execute(params![scan, device.id, ordinal, source, json(evidence)?])?;
        }
    }
    let mut previous =
        tx.prepare("SELECT min(first_seen) FROM topology_edges WHERE edge_key=?1 AND scan_id<?2")?;
    let mut save_edge = tx.prepare("INSERT INTO topology_edges VALUES (?1,?2,?3,?4)")?;
    for edge in &mut graph.links {
        let key = topology::link_key(edge);
        if let Some(first) =
            previous.query_row(params![key, scan], |row| row.get::<_, Option<i64>>(0))?
        {
            edge.first_seen = edge.first_seen.min(first);
        }
        save_edge.execute(params![scan, key, edge.first_seen, json(edge)?])?;
    }
    let mut save_network = tx.prepare("INSERT INTO networks VALUES (?1,?2,?3)")?;
    for network in &graph.networks {
        save_network.execute(params![scan, network.id, json(network)?])?;
    }
    Ok(())
}

fn add_networks(graph: &mut Graph, targets: BTreeSet<String>) {
    let mut address_members = BTreeMap::<IpAddr, Vec<&str>>::new();
    for device in &graph.devices {
        for &ip in &device.addresses {
            address_members.entry(ip).or_default().push(&device.id);
        }
    }
    for cidr in targets {
        let members = subnet_range(&cidr)
            .into_iter()
            .flat_map(|range| address_members.range(range))
            .flat_map(|(_, members)| members.iter().copied())
            .collect::<BTreeSet<_>>();
        graph.networks.push(Network {
            id: format!("subnet:{cidr}"),
            cidr: Some(cidr),
            vlan: None,
            members: members.into_iter().map(str::to_owned).collect(),
        });
    }
    let mut vlan_members = BTreeMap::<(&str, u16), BTreeSet<&str>>::new();
    for link in &graph.links {
        for &vlan in &link.vlans {
            vlan_members
                .entry((&link.a.device, vlan))
                .or_default()
                .insert(&link.b.device);
        }
    }
    for device in &graph.devices {
        if let Some(asset) = &device.asset {
            for vlan in &asset.vlans {
                let mut members = vlan_members
                    .remove(&(device.id.as_str(), vlan.id))
                    .unwrap_or_default();
                members.insert(&device.id);
                graph.networks.push(Network {
                    id: format!("vlan:{}:{}", device.id, vlan.id),
                    cidr: None,
                    vlan: Some(vlan.id),
                    members: members.into_iter().map(str::to_owned).collect(),
                });
            }
        }
    }
}

fn json<T: Serialize>(value: &T) -> Result<String> {
    Ok(serde_json::to_string(value)?)
}

fn read_json<T: DeserializeOwned, P: rusqlite::Params>(
    db: &Connection,
    sql: &str,
    parameters: P,
) -> Result<Vec<T>> {
    let mut statement = db.prepare(sql)?;
    let mut rows = statement.query(parameters)?;
    let mut output = Vec::new();
    while let Some(row) = rows.next()? {
        output.push(serde_json::from_str(&row.get::<_, String>(0)?)?);
    }
    Ok(output)
}
