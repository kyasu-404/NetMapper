use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct System {
    pub name: Option<String>,
    pub description: Option<String>,
    pub object_id: Option<String>,
    pub uptime_ticks: Option<u64>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Chassis {
    pub subtype: u32,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortId {
    pub subtype: u32,
    pub id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub index: u32,
    pub name: Option<String>,
    pub description: Option<String>,
    pub alias: Option<String>,
    pub kind: Option<u64>,
    pub mtu: Option<u64>,
    pub speed_bps: Option<u64>,
    pub admin_status: Option<u64>,
    pub oper_status: Option<u64>,
    pub mac: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePort {
    pub number: u32,
    pub interface: Option<u32>,
    pub pvid: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vlan {
    pub id: u16,
    pub name: Option<String>,
    pub fdb_id: Option<u32>,
    pub egress_ports: Vec<u32>,
    pub untagged_ports: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPort {
    pub number: u32,
    pub id: Option<PortId>,
    pub description: Option<String>,
    pub interface: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub observed_at: i64,
    #[serde(flatten)]
    pub data: Observation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Observation {
    Lldp {
        local_number: u32,
        local_port: Option<PortId>,
        remote_chassis: Option<Chassis>,
        remote_port: Option<PortId>,
        management_ips: Vec<IpAddr>,
        name: Option<String>,
        description: Option<String>,
        port_description: Option<String>,
        capabilities: Option<String>,
        interface: Option<u32>,
        time_mark: u32,
        remote_index: u32,
    },
    Fdb {
        mac: String,
        bridge_port: u32,
        interface: Option<u32>,
        vlans: Vec<u16>,
        fdb_id: Option<u32>,
        status: Option<u64>,
    },
    Neighbor {
        ip: IpAddr,
        mac: String,
        interface: u32,
        status: Option<u64>,
        state: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    Timeout,
    ConnectionRefused,
    NoRoute,
    AuthenticationFailure,
    UnsupportedOid,
    AccessDenied,
    MalformedResponse,
    PartialTable,
    DeviceUnreachable,
    InternalError,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub scope: String,
    pub kind: IssueKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub addresses: Vec<IpAddr>,
    pub polled_ip: IpAddr,
    pub responsive: bool,
    pub snmp: bool,
    pub icmp: Option<bool>,
    pub tcp_open: Vec<u16>,
    pub system: System,
    pub chassis: Option<Chassis>,
    pub interfaces: Vec<Interface>,
    pub local_ports: Vec<LocalPort>,
    pub bridge_ports: Vec<BridgePort>,
    pub vlans: Vec<Vlan>,
    pub evidence: Vec<Evidence>,
    pub issues: Vec<Issue>,
}

impl Asset {
    pub fn for_ip(ip: IpAddr) -> Self {
        Self {
            addresses: vec![ip],
            polled_ip: ip,
            responsive: false,
            snmp: false,
            icmp: None,
            tcp_open: vec![],
            system: System::default(),
            chassis: None,
            interfaces: vec![],
            local_ports: vec![],
            bridge_ports: vec![],
            vlans: vec![],
            evidence: vec![],
            issues: vec![],
        }
    }

    pub fn issue(&mut self, scope: impl Into<String>, kind: IssueKind) {
        self.issues.push(Issue {
            scope: scope.into(),
            kind,
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub unknown: bool,
    pub addresses: Vec<IpAddr>,
    pub asset: Option<Asset>,
    pub label: String,
    pub notes: Option<String>,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Endpoint {
    pub device: String,
    pub port: Option<PortId>,
    pub interface: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Physical,
    Inferred,
    Logical,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    High,
    Inferred,
    Weak,
    Manual,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Source {
    pub protocol: String,
    pub device: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub a: Endpoint,
    pub b: Endpoint,
    pub kind: LinkKind,
    pub confidence: Confidence,
    pub sources: Vec<Source>,
    pub vlans: Vec<u16>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub conflict: bool,
    pub current: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub id: String,
    pub cidr: Option<String>,
    pub vlan: Option<u16>,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Graph {
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
    pub networks: Vec<Network>,
    pub warnings: Vec<String>,
}
