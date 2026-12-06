use crate::{
    model::{Confidence, Endpoint, LinkKind},
    storage::Snapshot,
};
use anyhow::Result;
use clap::ValueEnum;
use std::{io::Write, path::Path};

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Json,
    Csv,
    Dot,
}

#[derive(Clone, Copy, Default, ValueEnum)]
pub enum CsvTable {
    #[default]
    Devices,
    Interfaces,
    Links,
}

pub fn file(path: &Path, snapshot: &Snapshot, format: Format, table: CsvTable) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    match format {
        Format::Json => json(&mut output, snapshot)?,
        Format::Dot => dot(&mut output, snapshot)?,
        Format::Csv => csv(&mut output, snapshot, table)?,
    }
    output.as_file_mut().sync_all()?;
    output
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(())
}

pub fn json(output: &mut impl Write, value: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *output, value)?;
    writeln!(output)?;
    Ok(())
}

pub fn dot(output: &mut impl Write, snapshot: &Snapshot) -> Result<()> {
    writeln!(output, "graph NetMapper {{")?;
    writeln!(output, "  graph [overlap=false];")?;
    writeln!(output, "  node [shape=box];")?;
    for device in &snapshot.graph.devices {
        let mut label = device.label.clone();
        if !device.addresses.is_empty() && label != device.addresses[0].to_string() {
            label.push('\n');
            label.push_str(&device.addresses[0].to_string());
        }
        let style = if device.unknown { "dashed" } else { "solid" };
        writeln!(
            output,
            "  {} [label={}, style={style}];",
            quoted(&device.id),
            quoted(&label)
        )?;
    }
    for network in &snapshot.graph.networks {
        let label = network
            .cidr
            .clone()
            .unwrap_or_else(|| format!("VLAN {}", network.vlan.unwrap_or_default()));
        writeln!(
            output,
            "  {} [label={}, shape=ellipse];",
            quoted(&network.id),
            quoted(&label)
        )?;
        for member in &network.members {
            writeln!(
                output,
                "  {} -- {} [color=gray80, style=dotted];",
                quoted(&network.id),
                quoted(member)
            )?;
        }
    }
    for link in &snapshot.graph.links {
        let (style, color) = match link.confidence {
            Confidence::Confirmed => ("bold", "#19704c"),
            Confidence::High => ("solid", "#2558a3"),
            Confidence::Inferred => ("dashed", "#a95b00"),
            Confidence::Weak => ("dotted", "#64676c"),
            Confidence::Manual => ("dashed", "#703ea1"),
        };
        let source = if link.conflict { " · conflict" } else { "" };
        let label = format!("{:?}{}", link.confidence, source);
        writeln!(
            output,
            "  {} -- {} [label={}, taillabel={}, headlabel={}, style={style}, color=\"{color}\"];",
            quoted(&link.a.device),
            quoted(&link.b.device),
            quoted(&label),
            quoted(&port_name(&link.a)),
            quoted(&port_name(&link.b))
        )?;
    }
    writeln!(output, "}}")?;
    Ok(())
}

pub fn port_name(endpoint: &Endpoint) -> String {
    endpoint
        .port
        .as_ref()
        .map(|port| port.id.clone())
        .or_else(|| endpoint.interface.map(|index| format!("ifIndex {index}")))
        .unwrap_or_default()
}

fn quoted(value: &str) -> String {
    let mut output = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            ch if ch.is_control() => output.push(' '),
            ch => output.push(ch),
        }
    }
    output.push('"');
    output
}

pub fn csv(output: &mut impl Write, snapshot: &Snapshot, table: CsvTable) -> Result<()> {
    let mut writer = csv::Writer::from_writer(output);
    match table {
        CsvTable::Devices => {
            writer.write_record([
                "id",
                "label",
                "addresses",
                "kind",
                "vendor",
                "model",
                "serial",
                "snmp",
                "unknown",
                "notes",
            ])?;
            for device in &snapshot.graph.devices {
                let system = device.asset.as_ref().map(|asset| &asset.system);
                writer.write_record([
                    spreadsheet(&device.id),
                    spreadsheet(&device.label),
                    joined(&device.addresses),
                    spreadsheet(device.kind.as_deref().unwrap_or_default()),
                    spreadsheet(system.and_then(|s| s.vendor.as_deref()).unwrap_or_default()),
                    spreadsheet(system.and_then(|s| s.model.as_deref()).unwrap_or_default()),
                    spreadsheet(system.and_then(|s| s.serial.as_deref()).unwrap_or_default()),
                    device
                        .asset
                        .as_ref()
                        .is_some_and(|asset| asset.snmp)
                        .to_string(),
                    device.unknown.to_string(),
                    spreadsheet(device.notes.as_deref().unwrap_or_default()),
                ])?;
            }
        }
        CsvTable::Interfaces => {
            writer.write_record([
                "device_id",
                "if_index",
                "name",
                "description",
                "alias",
                "type",
                "mtu",
                "speed_bps",
                "admin_status",
                "oper_status",
                "mac",
            ])?;
            for device in &snapshot.graph.devices {
                for interface in device.asset.iter().flat_map(|asset| &asset.interfaces) {
                    writer.write_record([
                        spreadsheet(&device.id),
                        interface.index.to_string(),
                        spreadsheet(interface.name.as_deref().unwrap_or_default()),
                        spreadsheet(interface.description.as_deref().unwrap_or_default()),
                        spreadsheet(interface.alias.as_deref().unwrap_or_default()),
                        optional(interface.kind),
                        optional(interface.mtu),
                        optional(interface.speed_bps),
                        optional(interface.admin_status),
                        optional(interface.oper_status),
                        optional(interface.mac.as_deref()),
                    ])?;
                }
            }
        }
        CsvTable::Links => {
            writer.write_record([
                "a_device",
                "a_port",
                "a_if_index",
                "b_device",
                "b_port",
                "b_if_index",
                "kind",
                "confidence",
                "vlans",
                "sources",
                "first_seen",
                "last_seen",
                "current",
                "conflict",
            ])?;
            for link in &snapshot.graph.links {
                writer.write_record([
                    spreadsheet(&link.a.device),
                    spreadsheet(&port_name(&link.a)),
                    optional(link.a.interface),
                    spreadsheet(&link.b.device),
                    spreadsheet(&port_name(&link.b)),
                    optional(link.b.interface),
                    kind(link.kind).into(),
                    format!("{:?}", link.confidence).to_ascii_lowercase(),
                    joined(&link.vlans),
                    serde_json::to_string(&link.sources)?,
                    link.first_seen.to_string(),
                    link.last_seen.to_string(),
                    link.current.to_string(),
                    link.conflict.to_string(),
                ])?;
            }
        }
    }
    writer.flush()?;
    Ok(())
}

pub fn kind(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Physical => "physical",
        LinkKind::Inferred => "inferred",
        LinkKind::Logical => "logical",
        LinkKind::Manual => "manual",
    }
}

fn optional(value: Option<impl ToString>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

pub fn joined(items: &[impl ToString]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(";")
}

fn spreadsheet(value: &str) -> String {
    if value.starts_with(['\t', '\r', '\n']) || value.trim_start().starts_with(['=', '+', '-', '@'])
    {
        format!("'{value}")
    } else {
        value.into()
    }
}
