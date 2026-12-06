use crate::config::{Config, HARD_TARGET_LIMIT};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

#[derive(Debug)]
pub struct TargetPlan {
    pub addresses: BTreeSet<IpAddr>,
    pub inputs: BTreeSet<String>,
    pub networks: BTreeSet<String>,
}

pub fn plan<'a>(
    config: &Config,
    inputs: impl IntoIterator<Item = &'a str>,
    allow_large: bool,
) -> Result<TargetPlan> {
    let limit = if allow_large {
        ensure!(
            config.discovery.allow_large_scans,
            "enable discovery.allow_large_scans in the configuration before confirming a large scan"
        );
        HARD_TARGET_LIMIT
    } else {
        config.discovery.max_targets
    };
    expand(inputs, limit)
}

pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            (!line.is_empty()).then_some(line)
        })
}

pub fn input_file(path: &Path, total_bytes: &mut u64) -> Result<String> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    ensure!(*total_bytes <= LIMIT, "target files exceed 8 MiB total");
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(LIMIT + 1 - *total_bytes)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let total = *total_bytes + bytes.len() as u64;
    ensure!(total <= LIMIT, "target files exceed 8 MiB total");
    let contents = String::from_utf8(bytes)
        .with_context(|| format!("cannot read {} as UTF-8", path.display()))?;
    *total_bytes = total;
    Ok(contents)
}

pub fn expand<'a>(inputs: impl IntoIterator<Item = &'a str>, limit: usize) -> Result<TargetPlan> {
    let mut plan = TargetPlan {
        addresses: BTreeSet::new(),
        inputs: BTreeSet::new(),
        networks: BTreeSet::new(),
    };
    for input in inputs {
        if let Some((address, prefix)) = input.split_once('/') {
            let ip: IpAddr = address
                .parse()
                .with_context(|| format!("invalid CIDR: {input}"))?;
            let prefix: u32 = prefix
                .parse()
                .with_context(|| format!("invalid CIDR: {input}"))?;
            let (bits, value) = match ip {
                IpAddr::V4(v4) => (32, u128::from(u32::from(v4))),
                IpAddr::V6(v6) => (128, u128::from(v6)),
            };
            ensure!(prefix <= bits, "invalid CIDR prefix: {input}");
            let host_bits = bits - prefix;
            let mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
            let network = value & !mask;
            let mut first = network;
            let mut last = network | mask;
            if bits == 32 && host_bits >= 2 {
                first += 1;
                last -= 1;
            }
            ensure!(
                last - first < limit as u128,
                "{input} exceeds the limit of {limit} targets"
            );
            let address = |number| {
                if bits == 32 {
                    IpAddr::V4(Ipv4Addr::from(number as u32))
                } else {
                    IpAddr::V6(Ipv6Addr::from(number))
                }
            };
            let cidr = format!("{}/{prefix}", address(network));
            plan.networks.insert(cidr.clone());
            if plan.inputs.insert(cidr) {
                for value in first..=last {
                    insert(&mut plan.addresses, address(value), limit)?;
                }
            }
        } else {
            let ip: IpAddr = input
                .parse()
                .with_context(|| format!("invalid IP address: {input}"))?;
            plan.inputs.insert(ip.to_string());
            insert(&mut plan.addresses, ip, limit)?;
        }
    }
    ensure!(!plan.addresses.is_empty(), "provide at least one target");
    Ok(plan)
}

fn insert(addresses: &mut BTreeSet<IpAddr>, ip: IpAddr, limit: usize) -> Result<()> {
    if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        bail!("target {ip} is not a unicast host");
    }
    if let IpAddr::V6(v6) = ip {
        ensure!(
            v6.to_ipv4_mapped().is_none(),
            "use an IPv4 literal for {ip}"
        );
        ensure!(
            !v6.is_unicast_link_local(),
            "link-local IPv6 requires an interface scope: {ip}"
        );
    }
    addresses.insert(ip);
    ensure!(
        addresses.len() <= limit,
        "target list exceeds the limit of {limit}"
    );
    Ok(())
}

pub fn subnet_range(cidr: &str) -> Option<std::ops::RangeInclusive<IpAddr>> {
    let (network, prefix) = cidr.split_once('/')?;
    let network: IpAddr = network.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    match network {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = u32::MAX.checked_shr(prefix).unwrap_or(0);
            let bits = u32::from(ip);
            Some(Ipv4Addr::from(bits & !mask).into()..=Ipv4Addr::from(bits | mask).into())
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = u128::MAX.checked_shr(prefix).unwrap_or(0);
            let bits = u128::from(ip);
            Some(Ipv6Addr::from(bits & !mask).into()..=Ipv6Addr::from(bits | mask).into())
        }
        _ => None,
    }
}
