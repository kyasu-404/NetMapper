use crate::{
    export::{kind, port_name},
    model::{Device, Link, LinkKind, Observation},
    storage::Snapshot,
    topology::link_key,
};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{collections::BTreeMap, io::Write};

pub fn scan(output: &mut impl Write, snapshot: &Snapshot) -> Result<()> {
    let graph = &snapshot.graph;
    let scan = &snapshot.scan;
    writeln!(
        output,
        "Scan {} ({}) · {} → {} (Unix UTC)",
        scan.id,
        scan.status,
        scan.started_at,
        scan.finished_at.unwrap_or(scan.started_at)
    )?;
    writeln!(
        output,
        "Scope: {}",
        scan.inputs.iter().cloned().collect::<Vec<_>>().join(", ")
    )?;
    writeln!(
        output,
        "Targets checked: {}/{} · responded: {} · SNMP: {}",
        snapshot.targets.len(),
        scan.target_count,
        snapshot.targets.iter().filter(|t| t.responsive).count(),
        snapshot.targets.iter().filter(|t| t.snmp).count()
    )?;
    writeln!(
        output,
        "Devices: {} · switches: {} · routers: {} · unknown neighbors: {}",
        graph.devices.iter().filter(|d| !d.unknown).count(),
        graph
            .devices
            .iter()
            .filter(|d| d.kind.as_deref() == Some("switch"))
            .count(),
        graph
            .devices
            .iter()
            .filter(|d| d.kind.as_deref() == Some("router"))
            .count(),
        graph.devices.iter().filter(|d| d.unknown).count()
    )?;
    writeln!(
        output,
        "LLDP links: {} · inferred via FDB: {} · conflicts: {}",
        graph
            .links
            .iter()
            .filter(|link| link.sources.iter().any(|source| source.protocol == "lldp"))
            .count(),
        graph
            .links
            .iter()
            .filter(|link| link.kind == LinkKind::Inferred)
            .count(),
        graph.warnings.len()
    )?;
    let mut counts = BTreeMap::<String, usize>::new();
    for issue in snapshot.targets.iter().flat_map(|target| &target.issues) {
        *counts.entry(format!("{:?}", issue.kind)).or_default() += 1;
    }
    for (issue, count) in counts {
        writeln!(output, "{issue}: {count}")?;
    }
    Ok(())
}

pub fn topology(output: &mut impl Write, snapshot: &Snapshot) -> Result<()> {
    scan(output, snapshot)?;
    for link in &snapshot.graph.links {
        writeln!(
            output,
            "{} [{}] ↔ {} [{}] · {} / {:?}{}",
            link.a.device,
            port_name(&link.a),
            link.b.device,
            port_name(&link.b),
            kind(link.kind),
            link.confidence,
            if link.conflict { " · conflict" } else { "" }
        )?;
        for source in &link.sources {
            writeln!(
                output,
                "  {} {} {}",
                source.protocol, source.device, source.detail
            )?;
        }
        if !link.vlans.is_empty() {
            writeln!(output, "  VLAN {}", crate::export::joined(&link.vlans))?;
        }
    }
    for warning in &snapshot.graph.warnings {
        writeln!(output, "Warning: {warning}")?;
    }
    Ok(())
}

pub fn doctor(output: &mut impl Write, snapshot: &Snapshot, device: Option<&str>) -> Result<()> {
    scan(output, snapshot)?;
    let selected = device
        .map(|id| {
            snapshot
                .graph
                .devices
                .iter()
                .find(|d| d.id == id)
                .context("device ID is absent from the scan")
        })
        .transpose()?;
    for target in &snapshot.targets {
        if selected.is_some_and(|device| !device.addresses.contains(&target.ip)) {
            continue;
        }
        if target.issues.is_empty() && selected.is_none() {
            continue;
        }
        writeln!(
            output,
            "{} · ICMP {:?} · SNMP {} · TCP open [{}]",
            target.ip,
            target.icmp,
            target.snmp,
            crate::export::joined(&target.tcp_open)
        )?;
        for issue in &target.issues {
            writeln!(output, "  {}: {:?}", issue.scope, issue.kind)?;
        }
    }
    if let Some(device) = selected {
        if let Some(asset) = &device.asset {
            let lldp = asset
                .evidence
                .iter()
                .filter(|e| matches!(e.data, Observation::Lldp { .. }))
                .count();
            let fdb = asset
                .evidence
                .iter()
                .filter(|e| matches!(e.data, Observation::Fdb { .. }))
                .count();
            writeln!(
                output,
                "{} · interfaces {} · LLDP entries {} · MAC entries {} · VLANs {}",
                device.label,
                asset.interfaces.len(),
                lldp,
                fdb,
                asset.vlans.len()
            )?;
        } else {
            writeln!(output, "{} · observed by another device", device.label)?;
        }
    }
    for warning in &snapshot.graph.warnings {
        writeln!(output, "Warning: {warning}")?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Delta {
    pub from: i64,
    pub to: i64,
    pub comparable_scope: bool,
    pub new_devices: Vec<String>,
    pub missing_devices: Vec<String>,
    pub changed_devices: BTreeMap<String, Vec<&'static str>>,
    pub new_links: Vec<String>,
    pub missing_links: Vec<String>,
    pub changed_links: Vec<String>,
}

pub fn diff(from: &Snapshot, to: &Snapshot) -> Delta {
    let mut delta = Delta {
        from: from.scan.id,
        to: to.scan.id,
        comparable_scope: from.scan.inputs == to.scan.inputs
            && from.scan.status == "complete"
            && to.scan.status == "complete",
        new_devices: vec![],
        missing_devices: vec![],
        changed_devices: BTreeMap::new(),
        new_links: vec![],
        missing_links: vec![],
        changed_links: vec![],
    };
    let before: BTreeMap<_, _> = from
        .graph
        .devices
        .iter()
        .map(|device| (&device.id, device))
        .collect();
    let after: BTreeMap<_, _> = to
        .graph
        .devices
        .iter()
        .map(|device| (&device.id, device))
        .collect();
    for (&id, device) in &after {
        match before.get(id) {
            None => delta.new_devices.push(id.clone()),
            Some(prior) => {
                let changes = compare_devices(prior, device);
                if !changes.is_empty() {
                    delta.changed_devices.insert(id.clone(), changes);
                }
            }
        }
    }
    delta.missing_devices.extend(
        before
            .keys()
            .filter(|id| !after.contains_key(*id))
            .map(|&id| id.clone()),
    );

    let before: BTreeMap<_, _> = from
        .graph
        .links
        .iter()
        .map(|link| (link_key(link), link))
        .collect();
    let after: BTreeMap<_, _> = to
        .graph
        .links
        .iter()
        .map(|link| (link_key(link), link))
        .collect();
    for (id, link) in &after {
        match before.get(id) {
            None => delta.new_links.push(describe_link(link)),
            Some(prior)
                if prior.confidence != link.confidence
                    || prior.conflict != link.conflict
                    || prior.vlans != link.vlans
                    || prior.kind != link.kind
                    || prior.current != link.current
                    || comparable_sources(prior) != comparable_sources(link)
                    || prior.a != link.a
                    || prior.b != link.b =>
            {
                delta.changed_links.push(describe_link(link))
            }
            _ => {}
        }
    }
    delta.missing_links.extend(
        before
            .iter()
            .filter(|(id, _)| !after.contains_key(*id))
            .map(|(_, link)| describe_link(link)),
    );
    delta
}

fn compare_devices(a: &Device, b: &Device) -> Vec<&'static str> {
    let mut changes = vec![];
    if a.addresses != b.addresses {
        changes.push("IP addresses");
    }
    if a.label != b.label || a.kind != b.kind {
        changes.push("name/type");
    }
    if let (Some(a), Some(b)) = (&a.asset, &b.asset) {
        if a.snmp != b.snmp {
            changes.push("SNMP availability");
        }
        let comparable_system = |device: &crate::model::System| {
            let mut system = device.clone();
            system.uptime_ticks = None;
            system
        };
        if comparable_system(&a.system) != comparable_system(&b.system) {
            changes.push("system data");
        }
        if a.interfaces != b.interfaces {
            changes.push("interfaces/MAC");
        }
        if a.vlans != b.vlans {
            changes.push("VLANs");
        }
        let lldp = |asset: &crate::model::Asset| {
            let mut neighbors = asset
                .evidence
                .iter()
                .filter_map(|evidence| match &evidence.data {
                    Observation::Lldp { .. } => {
                        let mut observation = evidence.data.clone();
                        if let Observation::Lldp {
                            time_mark,
                            remote_index,
                            ..
                        } = &mut observation
                        {
                            *time_mark = 0;
                            *remote_index = 0;
                        }
                        serde_json::to_string(&observation).ok()
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            neighbors.sort_unstable();
            neighbors.dedup();
            neighbors
        };
        if lldp(a) != lldp(b) {
            changes.push("LLDP neighbors");
        }
    }
    changes
}

fn describe_link(link: &Link) -> String {
    format!(
        "{} [{}] ↔ {} [{}] ({:?})",
        link.a.device,
        port_name(&link.a),
        link.b.device,
        port_name(&link.b),
        link.confidence
    )
}

fn comparable_sources(link: &Link) -> std::collections::BTreeSet<(&str, &str, &str)> {
    link.sources
        .iter()
        .map(|source| {
            let detail = if source.protocol == "lldp" {
                ""
            } else {
                source.detail.as_str()
            };
            (source.protocol.as_str(), source.device.as_str(), detail)
        })
        .collect()
}

pub fn diff_text(output: &mut impl Write, diff: &Delta) -> Result<()> {
    writeln!(output, "Scans {} → {}", diff.from, diff.to)?;
    if !diff.comparable_scope {
        writeln!(output, "The target scopes differ or a scan is incomplete.")?;
    }
    for (heading, values) in [
        ("New device", &diff.new_devices),
        ("Device absent from second snapshot", &diff.missing_devices),
        ("New link", &diff.new_links),
        ("Link absent from second snapshot", &diff.missing_links),
        ("Changed link", &diff.changed_links),
    ] {
        for value in values {
            writeln!(output, "{heading}: {value}")?;
        }
    }
    for (device, fields) in &diff.changed_devices {
        writeln!(output, "Changed device {device}: {}", fields.join(", "))?;
    }
    if diff.new_devices.is_empty()
        && diff.missing_devices.is_empty()
        && diff.changed_devices.is_empty()
        && diff.new_links.is_empty()
        && diff.missing_links.is_empty()
        && diff.changed_links.is_empty()
    {
        writeln!(output, "No changes in the compared observations.")?;
    }
    Ok(())
}
