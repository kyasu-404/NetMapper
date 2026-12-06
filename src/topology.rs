use crate::model::*;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

pub fn build(mut assets: Vec<Asset>, prior: &[Device]) -> Graph {
    assets.sort_by_key(|asset| (!asset.snmp, asset.polled_ip));
    let assets = merge_aliases(assets);
    let mut graph = Graph::default();
    let previous = index(
        prior
            .iter()
            .filter_map(|d| d.asset.as_ref().map(|a| (&d.id, a))),
    );
    let current = index(assets.iter().map(|asset| (&asset.polled_ip, asset)));
    let historical_ids: BTreeSet<_> = prior.iter().map(|device| device.id.as_str()).collect();
    let mut ids = BTreeSet::new();
    let mut assigned = Vec::new();

    for asset in &assets {
        let keys = identifiers(asset);
        let old = keys.iter().find_map(|key| {
            if current.get(key)?.len() != 1 {
                return None;
            }
            let candidates = previous.get(key)?;
            let &old = unique(candidates)?;
            let (id, prior_asset) = old;
            (!ids.contains(id) && compatible(asset, prior_asset)).then(|| id.clone())
        });
        let id = old.unwrap_or_else(|| {
            let mut prefix = format!("dev:{}", asset.polled_ip);
            if let Some(key) = keys.first().filter(|key| !key.starts_with("ip:")) {
                prefix.push(':');
                prefix.push_str(key);
            }
            if !historical_ids.contains(prefix.as_str()) && !ids.contains(&prefix) {
                return prefix;
            }
            graph.warnings.push(format!(
                "Conflicting device identity at {}",
                asset.polled_ip
            ));
            (2..)
                .map(|suffix| format!("{prefix}~{suffix}"))
                .find(|candidate| {
                    !historical_ids.contains(candidate.as_str()) && !ids.contains(candidate)
                })
                .expect("available device ID")
        });
        ids.insert(id.clone());
        assigned.push(id);
    }

    let index = index(assigned.iter().zip(assets.iter()));
    let mut unknowns = BTreeMap::new();
    let mut links = BTreeMap::<(LinkKind, Endpoint, Endpoint), Link>::new();
    let mut claims = BTreeMap::<(String, PortId), BTreeSet<(String, Option<PortId>)>>::new();
    let mut repeated_ports = BTreeSet::new();
    let mut arp = BTreeMap::<String, BTreeSet<IpAddr>>::new();
    for asset in &assets {
        for evidence in &asset.evidence {
            if let Observation::Neighbor {
                ip,
                mac,
                status,
                state,
                ..
            } = &evidence.data
                && neighbor_usable(*status, *state)
            {
                arp.entry(mac.clone()).or_default().insert(*ip);
            }
        }
    }

    for (id, asset) in assigned.iter().zip(&assets) {
        let mut port_ids = BTreeSet::new();
        for port in asset.local_ports.iter().filter_map(|port| port.id.as_ref()) {
            if !port_ids.insert(port) {
                repeated_ports.insert((id.clone(), port.clone()));
            }
        }
        for evidence in &asset.evidence {
            let (a, b, mut kind, mut confidence, protocol, detail, vlans, conflict) =
                match &evidence.data {
                    Observation::Lldp {
                        local_port,
                        local_number,
                        remote_chassis,
                        remote_port,
                        management_ips,
                        name,
                        interface,
                        remote_index,
                        ..
                    } => {
                        let mut matches = BTreeMap::new();
                        let mut collision = false;
                        let mut keys = remote_chassis.iter().map(chassis_key).collect::<Vec<_>>();
                        keys.extend(management_ips.iter().map(ip_key));
                        if let Some(chassis) = remote_chassis
                            .as_ref()
                            .filter(|chassis| chassis.subtype == 4)
                        {
                            keys.push(mac_key(&chassis.id));
                        }
                        for key in keys {
                            if let Some(candidates) = index.get(&key) {
                                if let Some((peer, remote)) = unique(candidates) {
                                    matches.insert((*peer).clone(), *remote);
                                } else {
                                    collision = true;
                                }
                            }
                        }
                        let mut conflict = matches.len() > 1 || (collision && matches.is_empty());
                        let matched = (matches.len() == 1)
                            .then(|| matches.first_key_value())
                            .flatten();
                        if let Some((peer, remote)) = matched {
                            conflict |= peer == id
                                || matches!((&remote.chassis, remote_chassis), (Some(a), Some(b)) if a.subtype == b.subtype && a != b);
                        }
                        let a_port = local_port.clone().unwrap_or_else(|| PortId {
                            subtype: 0,
                            id: local_number.to_string(),
                        });
                        let a = endpoint(id, Some(a_port.clone()), *interface);
                        let b = if let Some((peer, remote)) = matched.filter(|_| !conflict) {
                            endpoint(
                                peer,
                                remote_port.clone(),
                                resolve_remote_port(remote, remote_port.as_ref()),
                            )
                        } else {
                            let identity = if conflict {
                                format!("{id}:{local_number}:{remote_index}")
                            } else if let Some(chassis) = remote_chassis {
                                chassis_key(chassis)
                            } else if let Some(ip) = management_ips.first() {
                                ip_key(ip)
                            } else {
                                format!("{id}:{local_number}:{remote_index}")
                            };
                            let peer = format!("unknown:lldp:{identity}");
                            unknowns.entry(peer.clone()).or_insert_with(|| Device {
                                id: peer.clone(),
                                unknown: true,
                                addresses: management_ips.clone(),
                                asset: None,
                                label: name.clone().unwrap_or_else(|| "Unknown Neighbor".into()),
                                notes: None,
                                kind: None,
                            });
                            endpoint(&peer, remote_port.clone(), None)
                        };
                        // Both endpoints can reveal a contradiction on the same advertised port.
                        claims
                            .entry((id.clone(), a_port))
                            .or_default()
                            .insert((b.device.clone(), b.port.clone()));
                        if let Some(port) = &b.port {
                            claims
                                .entry((b.device.clone(), port.clone()))
                                .or_default()
                                .insert((a.device.clone(), a.port.clone()));
                        }
                        let confidence = if !conflict
                            && local_port.is_some()
                            && remote_port.is_some()
                            && (matched.is_some() || remote_chassis.is_some())
                        {
                            Confidence::High
                        } else {
                            Confidence::Weak
                        };
                        (
                            a,
                            b,
                            LinkKind::Physical,
                            confidence,
                            "lldp",
                            format!("local port {local_number}, remote index {remote_index}"),
                            vec![],
                            conflict,
                        )
                    }
                    Observation::Fdb {
                        mac,
                        bridge_port,
                        interface,
                        vlans,
                        fdb_id,
                        status,
                    } => {
                        if *bridge_port == 0 || matches!(status, Some(2 | 4)) {
                            continue;
                        }
                        let (peer, conflict) = mac_peer(mac, arp.get(mac), &index, &mut unknowns);
                        let Some(peer) = peer.filter(|peer| peer != id) else {
                            if conflict {
                                graph
                                    .warnings
                                    .push(format!("{id}: ambiguous FDB identity for {mac}"));
                            }
                            continue;
                        };
                        let a = endpoint(
                            id,
                            Some(PortId {
                                subtype: 0,
                                id: format!("bridge:{bridge_port}"),
                            }),
                            *interface,
                        );
                        let protocol = if fdb_id.is_some() {
                            "q_bridge_mib"
                        } else {
                            "bridge_mib"
                        };
                        (
                            a,
                            endpoint(&peer, None, None),
                            LinkKind::Inferred,
                            Confidence::Inferred,
                            protocol,
                            format!("MAC {mac}, bridge port {bridge_port}"),
                            vlans.clone(),
                            conflict,
                        )
                    }
                    Observation::Neighbor {
                        ip,
                        mac,
                        interface,
                        status,
                        state,
                    } => {
                        if !neighbor_usable(*status, *state) {
                            continue;
                        }
                        let ips = BTreeSet::from([*ip]);
                        let (peer, conflict) = mac_peer(mac, Some(&ips), &index, &mut unknowns);
                        let Some(peer) = peer.filter(|peer| peer != id) else {
                            if conflict {
                                graph.warnings.push(format!(
                                    "{id}: conflicting IP/MAC observation {ip} / {mac}"
                                ));
                            }
                            continue;
                        };
                        (
                            endpoint(id, None, Some(*interface)),
                            endpoint(&peer, None, None),
                            LinkKind::Logical,
                            Confidence::Weak,
                            "ip_mib",
                            format!("{ip} / {mac}"),
                            vec![],
                            conflict,
                        )
                    }
                };
            if protocol == "lldp" {
                // A missing or ambiguous identity cannot establish a physical link.
                if confidence == Confidence::Weak
                    || is_aggregate(&a, &index)
                    || is_aggregate(&b, &index)
                {
                    kind = LinkKind::Logical;
                }
                if conflict {
                    confidence = Confidence::Weak;
                }
            }
            let (mut a, mut b) = (a, b);
            if protocol == "lldp" && endpoint_key(&b) < endpoint_key(&a) {
                std::mem::swap(&mut a, &mut b);
            }
            let source = Source {
                protocol: protocol.into(),
                device: id.clone(),
                detail,
            };
            let source_kind = if protocol == "lldp" {
                LinkKind::Physical
            } else {
                kind
            };
            let key = (source_kind, endpoint_key(&a), endpoint_key(&b));
            let current = !matches!(&evidence.data, Observation::Neighbor { state: Some(2), .. });
            let edge = links.entry(key).or_insert_with(|| Link {
                a: a.clone(),
                b: b.clone(),
                kind,
                confidence,
                sources: vec![],
                vlans: vec![],
                first_seen: evidence.observed_at,
                last_seen: evidence.observed_at,
                conflict,
                current,
            });
            edge.a.interface = edge.a.interface.or(a.interface);
            edge.b.interface = edge.b.interface.or(b.interface);
            if protocol == "lldp" && !edge.conflict {
                if kind == LinkKind::Physical {
                    edge.kind = LinkKind::Physical;
                }
                if confidence == Confidence::High {
                    edge.confidence = Confidence::High;
                }
            }
            edge.sources.push(source);
            edge.vlans.extend(vlans);
            edge.last_seen = edge.last_seen.max(evidence.observed_at);
            edge.first_seen = edge.first_seen.min(evidence.observed_at);
            edge.conflict |= conflict;
            edge.current |= current;
        }
    }

    for mut edge in links.into_values() {
        let lldp = edge.sources[0].protocol == "lldp";
        if lldp {
            for end in [&edge.a, &edge.b] {
                if let Some(port) = &end.port {
                    let port = (end.device.clone(), port.clone());
                    edge.conflict |= repeated_ports.contains(&port)
                        || claims.get(&port).is_some_and(|peers| peers.len() > 1);
                }
            }
            if is_aggregate(&edge.a, &index) || is_aggregate(&edge.b, &index) {
                edge.kind = LinkKind::Logical;
            }
            if edge.conflict {
                graph.warnings.push(format!(
                    "Contradictory LLDP observations: {} ↔ {}",
                    edge.a.device, edge.b.device
                ));
                edge.kind = LinkKind::Logical;
                edge.confidence = Confidence::Weak;
            } else if edge.kind == LinkKind::Physical
                && edge
                    .sources
                    .iter()
                    .any(|source| source.device == edge.a.device)
                && edge
                    .sources
                    .iter()
                    .any(|source| source.device == edge.b.device)
            {
                edge.confidence = Confidence::Confirmed;
            }
        }
        edge.sources.sort();
        edge.sources.dedup();
        edge.vlans.sort_unstable();
        edge.vlans.dedup();
        graph.links.push(edge);
    }
    graph.warnings.sort();
    graph.warnings.dedup();
    graph
        .devices
        .extend(assigned.into_iter().zip(assets).map(|(id, asset)| {
            Device {
                id,
                unknown: false,
                addresses: asset.addresses.clone(),
                label: asset
                    .system
                    .name
                    .clone()
                    .unwrap_or_else(|| asset.polled_ip.to_string()),
                notes: None,
                kind: asset.system.kind.clone(),
                asset: Some(asset),
            }
        }));
    graph.devices.extend(unknowns.into_values());
    graph
}

fn endpoint(device: &str, port: Option<PortId>, interface: Option<u32>) -> Endpoint {
    Endpoint {
        device: device.into(),
        port,
        interface,
    }
}

fn endpoint_key(end: &Endpoint) -> Endpoint {
    let mut key = end.clone();
    if key.port.is_some() {
        key.interface = None;
    }
    key
}

pub fn link_key(link: &Link) -> String {
    // JSON keeps endpoint boundaries unambiguous even in device-supplied names.
    let source_kind = if link.sources.iter().any(|source| source.protocol == "lldp") {
        LinkKind::Physical
    } else {
        link.kind
    };
    serde_json::to_string(&(source_kind, endpoint_key(&link.a), endpoint_key(&link.b)))
        .expect("link identity is serializable")
}

pub fn resolve_remote_port(remote: &Asset, id: Option<&PortId>) -> Option<u32> {
    let id = id?;
    let mut ports = remote
        .local_ports
        .iter()
        .filter(|p| p.id.as_ref() == Some(id));
    if let Some(port) = ports.next() {
        return ports.next().is_none().then_some(port.interface).flatten();
    }
    let mut matching = remote
        .interfaces
        .iter()
        .filter(|iface| port_matches(id, iface));
    let first = matching.next()?;
    matching.next().is_none().then_some(first.index)
}

pub fn port_matches(id: &PortId, interface: &Interface) -> bool {
    let field = match id.subtype {
        1 => &interface.alias,
        3 => &interface.mac,
        5 => &interface.name,
        _ => return false,
    };
    field.as_deref() == Some(id.id.as_str())
}

fn is_aggregate(endpoint: &Endpoint, index: &Index<'_, String>) -> bool {
    let Some(interface) = endpoint.interface else {
        return false;
    };
    index
        .get(&format!("id:{}", endpoint.device))
        .and_then(|v| v.first())
        .is_some_and(|(_, asset)| {
            asset
                .interfaces
                .iter()
                .any(|port| port.index == interface && port.kind == Some(161))
        })
}

fn mac_peer(
    mac: &str,
    ips: Option<&BTreeSet<IpAddr>>,
    index: &Index<'_, String>,
    unknowns: &mut BTreeMap<String, Device>,
) -> (Option<String>, bool) {
    if !usable_mac(mac) {
        return (None, false);
    }
    let mut found = BTreeSet::new();
    for key in std::iter::once(mac_key(mac)).chain(ips.into_iter().flatten().map(ip_key)) {
        if let Some(known) = index.get(&key) {
            if let Some((device, _)) = unique(known) {
                found.insert((*device).clone());
            } else {
                return (None, true);
            }
        }
    }
    match (found.len(), ips.and_then(unique_set)) {
        (1, _) => (found.pop_first(), false),
        (0, Some(ip)) => {
            let id = format!("unknown:ip:{ip}:{mac}");
            unknowns.entry(id.clone()).or_insert_with(|| Device {
                id: id.clone(),
                unknown: true,
                addresses: vec![*ip],
                asset: None,
                label: ip.to_string(),
                notes: None,
                kind: None,
            });
            (Some(id), false)
        }
        _ => (None, found.len() > 1),
    }
}

type Index<'a, K> = HashMap<String, Vec<(&'a K, &'a Asset)>>;

fn index<'a, K: ToString + 'a>(
    assets: impl IntoIterator<Item = (&'a K, &'a Asset)>,
) -> Index<'a, K> {
    let mut index = Index::new();
    for (key, asset) in assets {
        for id in identifiers(asset)
            .into_iter()
            .chain(std::iter::once(format!("id:{}", key.to_string())))
        {
            index.entry(id).or_default().push((key, asset));
        }
    }
    index
}

fn unique<T>(items: &[T]) -> Option<&T> {
    match items {
        [one] => Some(one),
        _ => None,
    }
}

fn unique_set<T: Ord>(items: &BTreeSet<T>) -> Option<&T> {
    (items.len() == 1).then(|| items.first()).flatten()
}

fn chassis_key(chassis: &Chassis) -> String {
    format!("chassis:{}:{}", chassis.subtype, chassis.id)
}

fn ip_key(ip: &IpAddr) -> String {
    format!("ip:{ip}")
}
fn mac_key(mac: &str) -> String {
    format!("mac:{mac}")
}

pub fn identifiers(asset: &Asset) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(chassis) = &asset.chassis
        && (chassis.subtype != 4 || usable_mac(&chassis.id))
    {
        keys.push(chassis_key(chassis));
    }
    if let (Some(vendor), Some(serial)) = (&asset.system.vendor, &asset.system.serial) {
        keys.push(format!("serial:{vendor}:{serial}"));
    }
    let mut macs: BTreeSet<_> = asset
        .interfaces
        .iter()
        .filter_map(|i| i.mac.as_deref())
        .filter(|mac| usable_mac(mac))
        .collect();
    if let Some(chassis) = &asset.chassis
        && chassis.subtype == 4
        && usable_mac(&chassis.id)
    {
        macs.insert(&chassis.id);
    }
    keys.extend(macs.into_iter().map(mac_key));
    if let (Some(object), Some(name)) = (&asset.system.object_id, &asset.system.name) {
        keys.push(format!("name:{object}:{name}"));
    }
    keys.extend(asset.addresses.iter().map(ip_key));
    keys
}

pub fn usable_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac != "00:00:00:00:00:00"
        && mac
            .get(..2)
            .and_then(|prefix| u8::from_str_radix(prefix, 16).ok())
            .is_some_and(|byte| byte & 1 == 0)
        && ![
            "00:00:5e:00:01:",
            "00:00:5e:00:02:",
            "00:00:0c:07:ac:",
            "00:05:73:a0:",
            "00:07:b4:",
        ]
        .iter()
        .any(|prefix| mac.starts_with(prefix))
}

fn neighbor_usable(status: Option<u64>, state: Option<u64>) -> bool {
    !matches!(status, Some(2 | 5)) && !matches!(state, Some(5 | 7))
}

fn compatible(a: &Asset, b: &Asset) -> bool {
    !matches!((&a.chassis, &b.chassis), (Some(a), Some(b)) if a.subtype == b.subtype && a != b)
        && !matches!((&a.system.serial, &b.system.serial), (Some(a), Some(b)) if a != b)
        && !matches!((&a.system.vendor, &b.system.vendor), (Some(a), Some(b)) if a != b)
}

fn same_hardware(a: &Asset, b: &Asset) -> bool {
    if matches!((&a.chassis, &b.chassis), (Some(x), Some(y)) if x == y) {
        return true;
    }
    if matches!(
        (
            &a.system.vendor,
            &a.system.serial,
            &b.system.vendor,
            &b.system.serial
        ),
        (Some(v1), Some(s1), Some(v2), Some(s2)) if v1 == v2 && s1 == s2
    ) {
        return true;
    }
    let a_macs: BTreeSet<_> = a
        .interfaces
        .iter()
        .filter_map(|i| i.mac.as_deref())
        .filter(|mac| usable_mac(mac))
        .collect();
    !a_macs.is_empty()
        && b.interfaces
            .iter()
            .filter_map(|i| i.mac.as_deref())
            .any(|mac| a_macs.contains(mac))
}

fn merge_aliases(assets: Vec<Asset>) -> Vec<Asset> {
    let mut primaries: Vec<Asset> = Vec::new();
    let mut address_owners = BTreeMap::<IpAddr, Vec<usize>>::new();
    for asset in assets {
        let owner = address_owners
            .get(&asset.polled_ip)
            .and_then(|owners| unique(owners))
            .copied()
            .filter(|&idx| {
                let other = &primaries[idx];
                other.snmp
                    && compatible(other, &asset)
                    && (!asset.snmp
                        || (asset.addresses.contains(&other.polled_ip)
                            && same_hardware(&asset, other)))
            });
        if let Some(idx) = owner {
            let other = &mut primaries[idx];
            other.responsive |= asset.responsive;
            other.icmp = match (other.icmp, asset.icmp) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), _) | (_, Some(false)) => Some(false),
                _ => None,
            };
            for port in asset.tcp_open {
                if !other.tcp_open.contains(&port) {
                    other.tcp_open.push(port);
                }
            }
            other.tcp_open.sort_unstable();
            for issue in asset.issues {
                if !other.issues.contains(&issue) {
                    other.issues.push(issue);
                }
            }
            for ip in asset.addresses {
                if !other.addresses.contains(&ip) {
                    other.addresses.push(ip);
                    address_owners.entry(ip).or_default().push(idx);
                }
            }
            other.addresses.sort();
        } else {
            for ip in &asset.addresses {
                address_owners.entry(*ip).or_default().push(primaries.len());
            }
            primaries.push(asset);
        }
    }
    primaries
}
