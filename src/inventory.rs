use crate::{
    config::Discovery,
    mib::{self, Rows},
    model::{Asset, IssueKind, now},
    snmp::{Binding, Data, Failure, SnmpClient},
};
use serde::{Deserialize, Serialize};

const RAW_LIMIT: usize = 1024 * 1024;
const TABLE_BYTES_LIMIT: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Raw {
    pub group: String,
    pub observed_at: i64,
    #[serde(flatten)]
    pub binding: Binding,
}

struct Recorder {
    records: Vec<Raw>,
    bytes_left: usize,
    truncated: bool,
}

impl Recorder {
    fn new() -> Self {
        Self {
            records: vec![],
            bytes_left: RAW_LIMIT,
            truncated: false,
        }
    }

    fn add(&mut self, group: &str, observed_at: i64, binding: &Binding) {
        let cost = binding_size(binding) * 4;
        if cost <= self.bytes_left {
            self.bytes_left -= cost;
            self.records.push(Raw {
                group: group.into(),
                observed_at,
                binding: binding.clone(),
            });
        } else {
            self.truncated = true;
        }
    }
}

fn binding_size(binding: &Binding) -> usize {
    let variable = match &binding.value {
        Data::Octets(bytes) => bytes.len(),
        Data::Oid(oid) => oid.len(),
        _ => 0,
    };
    64 + binding.oid.len() * 4 + variable
}

pub async fn inventory<C: SnmpClient>(
    client: &C,
    asset: &mut Asset,
    settings: &Discovery,
) -> (Vec<Raw>, Option<Failure>) {
    let mut raw = settings.store_raw.then(Recorder::new);
    let system = match scalars(
        client,
        mib::SYSTEM,
        &[1, 2, 3, 5],
        "SNMP system",
        &mut raw,
        asset,
    )
    .await
    {
        Ok(system) => system,
        Err(failure) => return (vec![], Some(failure)),
    };
    asset.snmp = true;
    asset.responsive = true;
    mib::inventory_system(&system, asset);
    if let Ok(local) = scalars(
        client,
        mib::LLDP_LOCAL,
        &[1, 2, 3, 4, 6],
        "LLDP local system",
        &mut raw,
        asset,
    )
    .await
    {
        mib::local_system(&local, asset);
    }

    // Keep an SNMP page in memory while advancing the cursor, then discard
    // each table after it is normalized. A broken walk keeps earlier pages.
    let mut poll = TablePoll {
        client,
        asset,
        raw: &mut raw,
        limit: settings.max_table_entries,
    };
    let base = poll.table("IF-MIB ifTable", mib::IF).await;
    let extended = poll.table("IF-MIB ifXTable", mib::IF_X).await;
    poll.asset.interfaces = mib::interfaces(base.rows, extended.rows);

    let entity = poll.table("ENTITY-MIB", mib::ENTITY).await;
    mib::entity(entity.rows, poll.asset);

    let bridge = poll
        .table("BRIDGE-MIB bridge ports", mib::BRIDGE_PORT)
        .await;
    let pvid = poll.table("Q-BRIDGE-MIB PVID", mib::VLAN_PVID).await;
    let bridge = mib::bridge_ports(bridge.rows, pvid.rows);
    poll.asset.bridge_ports = bridge.values().cloned().collect();

    let local = poll.table("LLDP local ports", mib::LLDP_PORT).await;
    poll.asset.local_ports = mib::local_ports(local.rows, &poll.asset.interfaces, &bridge);
    let remote = poll.table("LLDP neighbors", mib::LLDP_REMOTE).await;
    if !remote.rows.is_empty() {
        let management = poll
            .table("LLDP management addresses", mib::LLDP_REMOTE_ADDRESS)
            .await;
        poll.asset.evidence.extend(mib::lldp(
            remote.rows,
            management.rows,
            &poll.asset.local_ports,
            remote.observed_at,
        ));
    }

    let vlan_current = poll
        .table("Q-BRIDGE-MIB current VLANs", mib::VLAN_CURRENT)
        .await;
    let vlan_static = poll
        .table("Q-BRIDGE-MIB static VLANs", mib::VLAN_STATIC)
        .await;
    poll.asset.vlans = mib::vlans(vlan_current.rows, vlan_static.rows);
    let fdb = poll.table("BRIDGE-MIB FDB", mib::BRIDGE_FDB).await;
    let q_fdb = poll.table("Q-BRIDGE-MIB FDB", mib::Q_FDB).await;
    poll.asset.evidence.extend(mib::fdb(
        fdb.rows,
        false,
        &bridge,
        &poll.asset.vlans,
        fdb.observed_at,
    ));
    poll.asset.evidence.extend(mib::fdb(
        q_fdb.rows,
        true,
        &bridge,
        &poll.asset.vlans,
        q_fdb.observed_at,
    ));

    let ip = poll.table("IP-MIB addresses", mib::IP_ADDRESS).await;
    let address_types = if ip.rows.is_empty() {
        Rows::new()
    } else {
        poll.table("IP-MIB address types", mib::IP_ADDRESS_TYPE)
            .await
            .rows
    };
    let legacy_ip = if ip.rows.is_empty() {
        poll.table("IP-MIB IPv4 addresses", mib::IP_ADDRESS_V4)
            .await
            .rows
    } else {
        Rows::new()
    };
    poll.asset
        .addresses
        .extend(mib::addresses(ip.rows, address_types, legacy_ip));
    poll.asset.addresses.sort_unstable();
    poll.asset.addresses.dedup();
    let ip_neigh = poll.table("IP-MIB neighbors", mib::IP_NEIGHBOR).await;
    let arp = if ip_neigh.rows.is_empty() {
        Some(poll.table("IP-MIB ARP", mib::ARP).await)
    } else {
        None
    };
    poll.asset
        .evidence
        .extend(mib::neighbors(ip_neigh.rows, false, ip_neigh.observed_at));
    if let Some(arp) = arp {
        poll.asset
            .evidence
            .extend(mib::neighbors(arp.rows, true, arp.observed_at));
    }
    if poll.asset.system.kind.is_none() && !bridge.is_empty() {
        poll.asset.system.kind = Some("switch".into());
    }
    if raw.as_ref().is_some_and(|raw| raw.truncated) {
        asset.issue("raw observation size cap", IssueKind::PartialTable);
    }
    (raw.map(|raw| raw.records).unwrap_or_default(), None)
}

async fn scalars<C: SnmpClient>(
    client: &C,
    root: &[u32],
    columns: &[u32],
    group: &str,
    raw: &mut Option<Recorder>,
    asset: &mut Asset,
) -> Result<Rows, Failure> {
    let oids: Vec<_> = columns
        .iter()
        .map(|column| root.iter().copied().chain([*column, 0]).collect())
        .collect();
    let bindings = client.get(&oids).await.inspect_err(|error| {
        if let Some(kind) = issue(*error) {
            asset.issue(group, kind);
        }
    })?;
    let observed_at = now();
    let mut rows = Rows::new();
    let mut malformed = false;
    let mut missing = false;
    for binding in bindings {
        if !oids.contains(&binding.oid) {
            malformed = true;
            continue;
        }
        missing |= matches!(binding.value, Data::Missing);
        if let Some(raw) = raw {
            raw.add(group, observed_at, &binding);
        }
        malformed |= rows
            .insert(binding.oid[root.len()..].to_vec(), binding.value)
            .is_some();
    }
    if malformed || rows.len() != columns.len() {
        asset.issue(group, IssueKind::MalformedResponse);
    }
    if missing {
        asset.issue(group, IssueKind::UnsupportedOid);
    }
    if rows.is_empty() {
        return Err(Failure::Issue(IssueKind::MalformedResponse));
    }
    Ok(rows)
}

struct Table {
    rows: Rows,
    observed_at: i64,
}

struct TablePoll<'a, C> {
    client: &'a C,
    asset: &'a mut Asset,
    raw: &'a mut Option<Recorder>,
    limit: usize,
}

impl<C: SnmpClient> TablePoll<'_, C> {
    async fn table(&mut self, group: &str, root: &[u32]) -> Table {
        let mut table = Table {
            rows: Rows::new(),
            observed_at: now(),
        };
        let mut cursor = root.to_vec();
        let mut bulk = true;
        let mut bytes = 0;
        'walk: loop {
            let result = if bulk {
                self.client.bulk(&cursor, 24).await
            } else {
                self.client.next(&cursor).await
            };
            let mut page = match result {
                Ok(page) if bulk && page.is_empty() => {
                    bulk = false;
                    continue;
                }
                Ok(page) => page,
                Err(Failure::Cancelled) => break,
                Err(
                    Failure::TooBig
                    | Failure::Issue(IssueKind::MalformedResponse | IssueKind::UnsupportedOid),
                ) if bulk => {
                    bulk = false;
                    continue;
                }
                Err(failure) => {
                    if let Some(kind) = issue(failure) {
                        self.asset.issue(group, kind);
                    }
                    if !table.rows.is_empty() {
                        self.asset.issue(group, IssueKind::PartialTable);
                    }
                    break;
                }
            };
            let mut end = false;
            let before = table.rows.len();
            page.sort_by(|a, b| a.oid.cmp(&b.oid));
            table.observed_at = now();
            for binding in page {
                if matches!(binding.value, Data::End) || !binding.oid.starts_with(root) {
                    end = true;
                    continue;
                }
                if matches!(binding.value, Data::Missing) {
                    self.asset.issue(group, IssueKind::UnsupportedOid);
                    end = true;
                    continue;
                }
                if binding.oid <= cursor {
                    continue;
                }
                bytes += binding_size(&binding);
                if table.rows.len() == self.limit || bytes > TABLE_BYTES_LIMIT {
                    self.asset.issue(group, IssueKind::PartialTable);
                    break 'walk;
                }
                if let Some(raw) = self.raw {
                    raw.add(group, table.observed_at, &binding);
                }
                let Binding { oid, value } = binding;
                table.rows.insert(oid[root.len()..].to_vec(), value);
                cursor = oid;
            }
            if end {
                break;
            }
            if table.rows.len() == before {
                if bulk {
                    bulk = false;
                } else {
                    self.asset.issue(group, IssueKind::PartialTable);
                    break;
                }
            }
        }
        table
    }
}

pub fn issue(error: Failure) -> Option<IssueKind> {
    match error {
        Failure::Cancelled => None,
        Failure::TooBig => Some(IssueKind::PartialTable),
        Failure::Issue(kind) => Some(kind),
    }
}
