use netmapper::{
    config::Discovery,
    inventory::inventory,
    mib,
    model::{Asset, IssueKind},
    snmp::{Binding, Data, Failure, SnmpClient},
};

struct Fake;

fn oid(prefix: &[u32], suffix: &[u32]) -> Vec<u32> {
    [prefix, suffix].concat()
}

impl SnmpClient for Fake {
    async fn get(&self, oids: &[Vec<u32>]) -> Result<Vec<Binding>, Failure> {
        Ok(oids
            .iter()
            .rev()
            .map(|oid| Binding {
                oid: oid.clone(),
                value: if oid.as_slice() == [mib::SYSTEM, &[5, 0]].concat() {
                    Data::Octets(b"fixture".to_vec())
                } else {
                    Data::Missing
                },
            })
            .collect())
    }

    async fn next(&self, cursor: &[u32]) -> Result<Vec<Binding>, Failure> {
        if cursor == mib::IF {
            Ok(vec![Binding {
                oid: oid(mib::IF, &[2, 1]),
                value: Data::Octets(b"port1".to_vec()),
            }])
        } else {
            Err(Failure::Issue(IssueKind::Timeout))
        }
    }

    async fn bulk(&self, cursor: &[u32], _: u32) -> Result<Vec<Binding>, Failure> {
        if cursor == mib::IF {
            return Err(Failure::TooBig);
        }
        if cursor == mib::IF_X {
            let mut rows = (1..=240)
                .rev()
                .map(|id| Binding {
                    oid: oid(mib::IF_X, &[1, id]),
                    value: Data::Octets(format!("if{id}").into_bytes()),
                })
                .collect::<Vec<_>>();
            rows.push(Binding {
                oid: cursor.to_vec(),
                value: Data::End,
            });
            return Ok(rows);
        }
        Ok(vec![Binding {
            oid: cursor.to_vec(),
            value: Data::End,
        }])
    }
}

#[tokio::test]
async fn partial_table_falls_back_to_getnext_and_preserves_rows_and_other_mibs() {
    let mut asset = Asset::for_ip("192.0.2.1".parse().unwrap());
    let (_, failure) = inventory(&Fake, &mut asset, &Discovery::default()).await;
    assert!(failure.is_none());
    assert!(asset.snmp);
    assert_eq!(asset.interfaces.len(), 240);
    assert_eq!(asset.interfaces[0].name.as_deref(), Some("if1"));
    assert_eq!(asset.interfaces[0].description.as_deref(), Some("port1"));
    assert!(
        asset
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::PartialTable)
    );
    assert!(
        asset
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::UnsupportedOid)
    );
}

#[test]
fn normalizes_binary_and_textual_mac_addresses() {
    for mac in [
        &[0x12, 0xab, 0xcd, 0xef, 0x11, 0x22][..],
        b"12-AB-CD-EF-11-22",
        b"12ab.cdef.1122",
    ] {
        assert_eq!(
            mib::normalize_mac(mac).as_deref(),
            Some("12:ab:cd:ef:11:22")
        );
    }
    assert!(mib::normalize_mac(b"wrong").is_none());
}

#[test]
fn broadcast_and_anycast_entries_are_excluded_from_device_identity() {
    let unicast = vec![1, 4, 192, 0, 2, 1];
    let anycast = vec![1, 4, 192, 0, 2, 2];
    let broadcast = vec![1, 4, 192, 0, 2, 255];
    let addresses = [unicast.clone(), anycast.clone(), broadcast.clone()]
        .into_iter()
        .map(|ip| (ip, Data::Integer(3)))
        .collect();
    let types = [
        (unicast, Data::Integer(1)),
        (anycast, Data::Integer(2)),
        (broadcast, Data::Integer(3)),
    ]
    .into_iter()
    .collect();
    let addresses = mib::addresses(addresses, types, mib::Rows::new()).collect::<Vec<_>>();
    assert_eq!(
        addresses,
        vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
    );
}
