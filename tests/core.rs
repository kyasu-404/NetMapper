use std::net::IpAddr;

use netmapper::{
    model::{Asset, Chassis, Confidence, Evidence, LinkKind, Observation, PortId},
    targets::expand,
    topology::build,
};

#[test]
fn limits_apply_after_deduplication_and_before_expansion() {
    let plan = expand(["192.0.2.0/30", "192.0.2.2", "::1/128"], 3).unwrap();
    assert_eq!(plan.addresses.len(), 3);
    assert!(!plan.addresses.contains(&"192.0.2.3".parse().unwrap()));
    assert!(expand(["::/0"], 4096).is_err());
    assert!(expand(["192.0.2.0/30", "192.0.2.10"], 2).is_err());
    assert_eq!(expand(["192.0.2.0/31"], 2).unwrap().addresses.len(), 2);
}

fn asset(address: &str, chassis: &str) -> Asset {
    let mut device = Asset::for_ip(address.parse::<IpAddr>().unwrap());
    device.chassis = Some(Chassis {
        subtype: 7,
        id: chassis.into(),
    });
    device
}

fn port(id: &str) -> PortId {
    PortId {
        subtype: 5,
        id: id.into(),
    }
}

fn neighbor(device: &Asset, local: &str, remote: &str, num: u32) -> Observation {
    Observation::Lldp {
        local_number: num,
        local_port: Some(port(local)),
        remote_chassis: device.chassis.clone(),
        remote_port: Some(port(remote)),
        management_ips: vec![],
        name: None,
        description: None,
        port_description: None,
        capabilities: None,
        interface: None,
        time_mark: 0,
        remote_index: num,
    }
}

#[test]
fn reciprocal_lldp_deduplicates_but_distinguishes_parallel_links() {
    let mut a = asset("192.0.2.1", "a");
    let mut b = asset("192.0.2.2", "b");
    a.evidence = [neighbor(&b, "a1", "b1", 1), neighbor(&b, "a2", "b2", 2)]
        .map(|data| Evidence {
            observed_at: 20,
            data,
        })
        .to_vec();
    b.evidence = [neighbor(&a, "b1", "a1", 1), neighbor(&a, "b2", "a2", 2)]
        .map(|data| Evidence {
            observed_at: 21,
            data,
        })
        .to_vec();
    let graph = build(vec![a, b], &[]);
    assert_eq!(graph.links.len(), 2);
    assert!(
        graph
            .links
            .iter()
            .all(|edge| edge.confidence == Confidence::Confirmed)
    );
    assert!(
        graph
            .links
            .iter()
            .all(|edge| edge.kind == LinkKind::Physical)
    );
    assert!(graph.links.iter().all(|edge| edge.sources.len() == 2));
}

#[test]
fn contradictory_ports_preserve_the_observations_without_confirmation() {
    let mut a = asset("192.0.2.1", "a");
    let mut b = asset("192.0.2.2", "b");
    a.evidence.push(Evidence {
        observed_at: 20,
        data: neighbor(&b, "a1", "b1", 1),
    });
    b.evidence.push(Evidence {
        observed_at: 20,
        data: neighbor(&a, "b1", "a2", 1),
    });
    let graph = build(vec![a, b], &[]);
    assert_eq!(graph.links.len(), 2);
    assert!(graph.links.iter().all(|edge| edge.conflict));
    assert!(
        graph
            .links
            .iter()
            .all(|edge| edge.confidence != Confidence::Confirmed)
    );
}

#[test]
fn unique_chassis_preserves_identity_when_ip_changes() {
    let prior = build(vec![asset("192.0.2.1", "a")], &[]);
    let next = build(vec![asset("192.0.2.99", "a")], &prior.devices);
    assert_eq!(next.devices[0].id, prior.devices[0].id);
    assert_ne!(next.devices[0].addresses, prior.devices[0].addresses);
}

#[test]
fn identity_conflict_creates_a_new_device_even_if_the_chassis_and_ip_match() {
    let mut device = asset("192.0.2.1", "reused");
    device.system.vendor = Some("Fixture Vendor".into());
    device.system.serial = Some("old-serial".into());
    let prior = build(vec![device.clone()], &[]);
    device.system.serial = Some("new-serial".into());
    let next = build(vec![device], &prior.devices);
    assert_ne!(next.devices[0].id, prior.devices[0].id);
}

#[test]
fn virtual_or_ambiguous_macs_do_not_establish_a_peer() {
    use netmapper::model::Interface;

    let mut switch = asset("192.0.2.1", "switch");
    let mut left = asset("192.0.2.2", "left");
    let mut right = asset("192.0.2.3", "right");
    for (mac, vlan) in [("00:00:5e:00:01:01", 100), ("02:00:00:00:00:01", 200)] {
        switch.evidence.push(Evidence {
            observed_at: 20,
            data: Observation::Fdb {
                mac: mac.into(),
                bridge_port: 1,
                interface: Some(5),
                vlans: vec![vlan],
                fdb_id: Some(vlan.into()),
                status: Some(3),
            },
        });
        for asset in [&mut left, &mut right] {
            asset.interfaces.push(Interface {
                index: u32::from(vlan),
                mac: Some(mac.into()),
                ..Default::default()
            });
        }
    }
    let graph = build(vec![switch, left, right], &[]);
    assert!(graph.links.is_empty());
    assert_eq!(graph.warnings.len(), 1);
}
