use crate::{
    model::*,
    snmp::Data,
    topology::{port_matches, usable_mac},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const SYSTEM: &[u32] = &[1, 3, 6, 1, 2, 1, 1];
pub const LLDP_LOCAL: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3];
pub const IF: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1];
pub const IF_X: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1];
pub const ENTITY: &[u32] = &[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];
pub const BRIDGE_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
pub const BRIDGE_FDB: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1];
pub const Q_FDB: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1];
pub const VLAN_CURRENT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1];
pub const VLAN_STATIC: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1];
pub const VLAN_PVID: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1];
pub const LLDP_PORT: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1];
pub const LLDP_REMOTE: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];
pub const LLDP_REMOTE_ADDRESS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 2, 1];
pub const IP_ADDRESS: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 34, 1, 3];
pub const IP_ADDRESS_TYPE: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 34, 1, 4];
pub const IP_ADDRESS_V4: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 20, 1, 2];
pub const IP_NEIGHBOR: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 35, 1];
pub const ARP: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 22, 1];

pub type Rows = BTreeMap<Vec<u32>, Data>;
type Columns = BTreeMap<u32, Data>;

fn rows(table: Rows) -> BTreeMap<Vec<u32>, Columns> {
    let mut output = BTreeMap::<_, Columns>::new();
    for (suffix, value) in table {
        if let Some((&column, index)) = suffix.split_first() {
            output
                .entry(index.to_vec())
                .or_default()
                .insert(column, value);
        }
    }
    output
}

fn octets(value: Option<&Data>) -> Option<&[u8]> {
    match value? {
        Data::Octets(bytes) => Some(bytes),
        _ => None,
    }
}

fn number(value: Option<&Data>) -> Option<u64> {
    match value? {
        Data::Unsigned(number) => Some(*number),
        Data::Integer(number) => u64::try_from(*number).ok(),
        _ => None,
    }
}

fn u32_value(value: Option<&Data>) -> Option<u32> {
    number(value)?.try_into().ok()
}

fn text(value: Option<&Data>) -> Option<String> {
    let bytes = octets(value)?;
    let sanitized = String::from_utf8_lossy(bytes)
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(1024)
        .collect::<String>();
    let value = sanitized.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn hex(octets: &[u8], separator: &str) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(octets.len().saturating_mul(2 + separator.len()));
    for (index, octet) in octets.iter().enumerate() {
        if index != 0 {
            output.push_str(separator);
        }
        write!(&mut output, "{octet:02x}").expect("write to string");
    }
    output
}

pub fn normalize_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() == 6 {
        return Some(hex(bytes, ":"));
    }
    let text = std::str::from_utf8(bytes).ok()?.trim();
    let digits: Vec<_> = text
        .bytes()
        .filter(|b| !matches!(b, b':' | b'-' | b'.'))
        .collect();
    if digits.len() != 12 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    Some(
        digits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                pair.iter()
                    .map(|b| char::from(b.to_ascii_lowercase()))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn identifier(subtype: u32, value: &Data, mac_subtype: u32, ip_subtype: u32) -> Option<String> {
    let bytes = octets(Some(value)).filter(|b| !b.is_empty() && b.len() <= 255)?;
    if subtype == mac_subtype {
        return normalize_mac(bytes).filter(|mac| usable_mac(mac));
    }
    if subtype == ip_subtype {
        let (&kind, address) = bytes.split_first()?;
        if let Some(ip) = inet(kind.into(), address) {
            return Some(ip.to_string());
        }
    }
    if let Ok(value) = std::str::from_utf8(bytes) {
        let value = value.trim_matches('\0').trim();
        if !value.is_empty() && !value.starts_with("hex:") && !value.chars().any(char::is_control) {
            return Some(value.to_owned());
        }
    }
    Some(format!("hex:{}", hex(bytes, "")))
}

fn chassis(subtype: Option<&Data>, value: Option<&Data>) -> Option<Chassis> {
    let subtype = u32_value(subtype).filter(|value| (1..=7).contains(value))?;
    Some(Chassis {
        subtype,
        id: identifier(subtype, value?, 4, 5)?,
    })
}

fn port(subtype: Option<&Data>, value: Option<&Data>) -> Option<PortId> {
    let subtype = u32_value(subtype).filter(|value| (1..=7).contains(value))?;
    Some(PortId {
        subtype,
        id: identifier(subtype, value?, 3, 4)?,
    })
}

pub fn inventory_system(data: &Rows, asset: &mut Asset) {
    asset.system.name = text(data.get([5, 0].as_slice()));
    asset.system.description = text(data.get([1, 0].as_slice()));
    asset.system.uptime_ticks = number(data.get([3, 0].as_slice()));
    if let Some(Data::Oid(oid)) = data.get([2, 0].as_slice()) {
        asset.system.object_id = Some(oid.clone());
        asset.system.vendor = oid
            .trim_start_matches('.')
            .strip_prefix("1.3.6.1.4.1.")
            .and_then(|enterprise| match enterprise.split('.').next()? {
                "9" => Some("Cisco"),
                "11" => Some("HP"),
                "2011" => Some("Huawei"),
                "2636" => Some("Juniper"),
                "674" => Some("Dell"),
                "14988" => Some("MikroTik"),
                "41112" => Some("Ubiquiti"),
                "11863" => Some("TP-Link"),
                _ => None,
            })
            .map(str::to_owned);
    }
}

pub fn local_system(data: &Rows, asset: &mut Asset) {
    asset.chassis = chassis(data.get([1, 0].as_slice()), data.get([2, 0].as_slice()));
    asset.system.name = asset
        .system
        .name
        .take()
        .or_else(|| text(data.get([3, 0].as_slice())));
    asset.system.description = asset
        .system
        .description
        .take()
        .or_else(|| text(data.get([4, 0].as_slice())));
    if let Some(&capabilities) = octets(data.get([6, 0].as_slice())).and_then(|bits| bits.first()) {
        asset.system.kind = match capabilities {
            bits if bits & 0x10 != 0 => Some("access_point"),
            bits if bits & 0x08 != 0 => Some("router"),
            bits if bits & 0x20 != 0 => Some("switch"),
            bits if bits & 0x01 != 0 => Some("endpoint"),
            _ => None,
        }
        .map(str::to_owned);
    }
}

pub fn entity(data: Rows, asset: &mut Asset) {
    let rows = rows(data);
    let mut chassis = rows
        .values()
        .filter(|row| number(row.get(&5)) == Some(3) && number(row.get(&4)) == Some(0));
    if let Some(row) = chassis.next().filter(|_| chassis.next().is_none()) {
        asset.system.serial = text(row.get(&11)).filter(|value| {
            !["0", "unknown", "n/a", "none"].contains(&value.to_ascii_lowercase().as_str())
        });
        asset.system.model = text(row.get(&13));
        if asset.system.vendor.is_none() {
            asset.system.vendor = text(row.get(&12));
        }
    }
}

pub fn interfaces(base: Rows, extended: Rows) -> Vec<Interface> {
    let mut output = BTreeMap::<u32, Interface>::new();
    for (index, row) in rows(base) {
        let [index] = *index.as_slice() else { continue };
        if index == 0 {
            continue;
        }
        let iface = output.entry(index).or_default();
        iface.index = index;
        iface.description = text(row.get(&2));
        iface.kind = number(row.get(&3));
        iface.mtu = number(row.get(&4));
        iface.speed_bps = number(row.get(&5)).filter(|speed| *speed > 0);
        iface.mac = octets(row.get(&6))
            .and_then(normalize_mac)
            .filter(|mac| mac != "00:00:00:00:00:00");
        iface.admin_status = number(row.get(&7));
        iface.oper_status = number(row.get(&8));
    }
    for (index, row) in rows(extended) {
        let [index] = *index.as_slice() else { continue };
        if index == 0 {
            continue;
        }
        let iface = output.entry(index).or_default();
        iface.index = index;
        iface.name = text(row.get(&1));
        iface.alias = text(row.get(&18));
        if iface
            .speed_bps
            .is_none_or(|speed| speed == u64::from(u32::MAX))
        {
            iface.speed_bps = number(row.get(&15))
                .filter(|speed| *speed > 0)
                .and_then(|speed| speed.checked_mul(1_000_000))
                .or(iface.speed_bps);
        }
    }
    output.into_values().collect()
}

pub fn bridge_ports(mapping: Rows, pvid: Rows) -> BTreeMap<u32, BridgePort> {
    let mut ports = BTreeMap::new();
    for (index, value) in mapping {
        if let [number] = *index.as_slice() {
            ports.insert(
                number,
                BridgePort {
                    number,
                    interface: u32_value(Some(&value)).filter(|index| *index != 0),
                    pvid: None,
                },
            );
        }
    }
    for (index, value) in pvid {
        if let [number] = *index.as_slice() {
            ports
                .entry(number)
                .or_insert(BridgePort {
                    number,
                    interface: None,
                    pvid: None,
                })
                .pvid = u32_value(Some(&value)).and_then(vlan_id);
        }
    }
    ports
}

pub fn local_ports(
    data: Rows,
    interfaces: &[Interface],
    bridge: &BTreeMap<u32, BridgePort>,
) -> Vec<LocalPort> {
    rows(data)
        .into_iter()
        .filter_map(|(index, row)| {
            let [number] = *index.as_slice() else {
                return None;
            };
            let id = port(row.get(&2), row.get(&3));
            let mut matches = interfaces
                .iter()
                .filter(|iface| id.as_ref().is_some_and(|id| port_matches(id, iface)));
            let explicit = matches
                .next()
                .filter(|_| matches.next().is_none())
                .map(|iface| iface.index);
            let bridge_index = bridge.get(&number).and_then(|port| port.interface);
            let interface = match (explicit, bridge_index) {
                (Some(a), Some(b)) if a != b => None,
                (a, b) => a.or(b),
            };
            Some(LocalPort {
                number,
                id,
                description: text(row.get(&4)),
                interface,
            })
        })
        .collect()
}

pub fn lldp(data: Rows, mgmt: Rows, local: &[LocalPort], now: i64) -> Vec<Evidence> {
    let local: BTreeMap<_, _> = local.iter().map(|port| (port.number, port)).collect();
    let mut addresses = BTreeMap::<[u32; 3], BTreeSet<IpAddr>>::new();
    for index in mgmt.into_keys() {
        if let [_, time, number, remote, family, len, address @ ..] = index.as_slice()
            && let Some(ip) = inet_index(*family, *len, address)
        {
            addresses
                .entry([*time, *number, *remote])
                .or_default()
                .insert(ip);
        }
    }
    rows(data)
        .into_iter()
        .filter_map(|(index, row)| {
            let [time_mark, local_number, remote_index] = *index.as_slice() else {
                return None;
            };
            let local = local.get(&local_number);
            let management_ips = addresses
                .remove(&[time_mark, local_number, remote_index])
                .unwrap_or_default()
                .into_iter()
                .collect();
            Some(Evidence {
                observed_at: now,
                data: Observation::Lldp {
                    local_number,
                    time_mark,
                    remote_index,
                    management_ips,
                    local_port: local.and_then(|port| port.id.clone()),
                    interface: local.and_then(|port| port.interface),
                    remote_chassis: chassis(row.get(&4), row.get(&5)),
                    remote_port: port(row.get(&6), row.get(&7)),
                    port_description: text(row.get(&8)),
                    name: text(row.get(&9)),
                    description: text(row.get(&10)),
                    capabilities: octets(row.get(&12)).map(|bits| hex(bits, "")),
                },
            })
        })
        .collect()
}

fn vlan_id(number: u32) -> Option<u16> {
    (1..=4094).contains(&number).then_some(number as u16)
}

fn port_list(value: Option<&Data>) -> Vec<u32> {
    octets(value)
        .unwrap_or_default()
        .iter()
        .enumerate()
        .flat_map(|(index, byte)| {
            (0..8).filter_map(move |bit| {
                (byte & (0x80 >> bit) != 0).then_some(index as u32 * 8 + bit + 1)
            })
        })
        .collect()
}

pub fn vlans(current: Rows, assigned: Rows) -> Vec<Vlan> {
    let mut vlans = BTreeMap::new();
    for (index, row) in rows(assigned) {
        if let [number] = *index.as_slice()
            && let Some(id) = vlan_id(number)
        {
            vlans.insert(
                id,
                Vlan {
                    id,
                    name: text(row.get(&1)),
                    fdb_id: None,
                    egress_ports: port_list(row.get(&2)),
                    untagged_ports: port_list(row.get(&4)),
                },
            );
        }
    }
    for (index, row) in rows(current) {
        if let [_, number] = *index.as_slice()
            && let Some(id) = vlan_id(number)
        {
            let vlan = vlans.entry(id).or_insert(Vlan {
                id,
                name: None,
                fdb_id: None,
                egress_ports: vec![],
                untagged_ports: vec![],
            });
            vlan.fdb_id = u32_value(row.get(&3));
            if row.contains_key(&4) {
                vlan.egress_ports = port_list(row.get(&4));
            }
            if row.contains_key(&5) {
                vlan.untagged_ports = port_list(row.get(&5));
            }
        }
    }
    vlans.into_values().collect()
}

pub fn fdb(
    table: Rows,
    q_bridge: bool,
    bridge: &BTreeMap<u32, BridgePort>,
    vlans: &[Vlan],
    now: i64,
) -> Vec<Evidence> {
    let mut fdb_vlans = BTreeMap::<u32, Vec<u16>>::new();
    for vlan in vlans {
        if let Some(fdb) = vlan.fdb_id {
            fdb_vlans.entry(fdb).or_default().push(vlan.id);
        }
    }
    rows(table)
        .into_iter()
        .filter_map(|(index, row)| {
            let (fdb_id, encoded_mac) = if q_bridge {
                let (&fdb_id, mac) = index.split_first()?;
                (Some(fdb_id), mac)
            } else {
                (None, index.as_slice())
            };
            let bytes = octet_index::<6>(encoded_mac)?;
            let mac = normalize_mac(&bytes)?;
            let bridge_port = u32_value(row.get(&2)).unwrap_or(0);
            let status = number(row.get(&3));
            Some(Evidence {
                observed_at: now,
                data: Observation::Fdb {
                    mac,
                    bridge_port,
                    interface: bridge.get(&bridge_port).and_then(|port| port.interface),
                    status,
                    vlans: fdb_id
                        .and_then(|fdb| fdb_vlans.get(&fdb))
                        .cloned()
                        .unwrap_or_default(),
                    fdb_id,
                },
            })
        })
        .collect()
}

fn octet_index<const N: usize>(encoded: &[u32]) -> Option<[u8; N]> {
    let mut octets = [0; N];
    if encoded.len() != N {
        return None;
    }
    for (octet, &encoded) in octets.iter_mut().zip(encoded) {
        *octet = u8::try_from(encoded).ok()?;
    }
    Some(octets)
}

fn inet(family: u32, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        1 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        2 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
        _ => None,
    }
}

fn inet_index(family: u32, length: u32, encoded: &[u32]) -> Option<IpAddr> {
    match (family, length) {
        (1, 4) => Some(Ipv4Addr::from(octet_index::<4>(encoded)?).into()),
        (2, 16) => Some(Ipv6Addr::from(octet_index::<16>(encoded)?).into()),
        _ => None,
    }
    .filter(|ip: &IpAddr| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback())
}

pub fn addresses(modern: Rows, types: Rows, legacy: Rows) -> impl Iterator<Item = IpAddr> {
    modern
        .into_keys()
        .filter_map(move |key| {
            if number(types.get(&key)).is_some_and(|kind| kind != 1) {
                return None;
            }
            let [family, len, encoded @ ..] = key.as_slice() else {
                return None;
            };
            inet_index(*family, *len, encoded)
        })
        .chain(legacy.into_keys().filter_map(|key| inet_index(1, 4, &key)))
        .filter(|ip| match ip {
            IpAddr::V4(ip) => !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        })
}

pub fn neighbors(table: Rows, legacy: bool, now: i64) -> Vec<Evidence> {
    rows(table)
        .into_iter()
        .filter_map(|(index, row)| {
            let (&interface, addresses) = index.split_first()?;
            let (ip, mac_col, status_col) = if legacy {
                (inet_index(1, 4, addresses)?, 2, 4)
            } else {
                let [family, length, encoded @ ..] = addresses else {
                    return None;
                };
                (inet_index(*family, *length, encoded)?, 4, 6)
            };
            let mac = normalize_mac(octets(row.get(&mac_col))?)?;
            Some(Evidence {
                observed_at: now,
                data: Observation::Neighbor {
                    ip,
                    mac,
                    interface,
                    status: number(row.get(&status_col)),
                    state: if legacy { None } else { number(row.get(&7)) },
                },
            })
        })
        .collect()
}
