use crate::{
    config::{AuthAlgorithm, General, Profile, SecurityLevel, Version},
    control::{Rate, cancelled},
    model::IssueKind,
};
use anyhow::{Context, Result, ensure};
use async_snmp::{
    Auth, AuthProtocol, Candidate, Client, ClientBuilder, Error, ErrorStatus, Oid, PrivProtocol,
    ReceiveLimits, ReceivedPacket, RequestRegistration, RequestTransport, Retry,
    RunningUdpEndpoint, UdpEndpoint, UdpHandle, UsmConfig, Value, VarBind, error::ErrorKind,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Data {
    Integer(i64),
    Unsigned(u64),
    Octets(Vec<u8>),
    Oid(String),
    Ip(IpAddr),
    Missing,
    End,
    Redacted,
    Null,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub oid: Vec<u32>,
    pub value: Data,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    TooBig,
    Issue(IssueKind),
}

pub trait SnmpClient: Send + Sync {
    fn get(&self, oids: &[Vec<u32>]) -> impl Future<Output = Result<Vec<Binding>, Failure>> + Send;
    fn next(&self, oid: &[u32]) -> impl Future<Output = Result<Vec<Binding>, Failure>> + Send;
    fn bulk(
        &self,
        oid: &[u32],
        count: u32,
    ) -> impl Future<Output = Result<Vec<Binding>, Failure>> + Send;
}

struct RatedUdp {
    inner: UdpHandle,
    rate: Arc<Rate>,
}

impl RequestTransport for RatedUdp {
    async fn send(&self, data: Bytes) -> async_snmp::Result<()> {
        let _permit = self.rate.wait().await;
        self.inner.send(data).await
    }

    async fn request_with<T, F>(
        &self,
        data: Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        let start = Instant::now();
        let _permit = timeout_at(registration.deadline(), self.rate.wait())
            .await
            .map_err(|_| {
                Error::Timeout {
                    target: self.peer_addr(),
                    elapsed: start.elapsed(),
                    retries: 0,
                }
                .boxed()
            })?;
        self.inner.request_with(data, registration, validate).await
    }

    fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn is_reliable(&self) -> bool {
        self.inner.is_reliable()
    }
    fn receive_limits(&self) -> ReceiveLimits {
        self.inner.receive_limits()
    }
    fn send_capacity(&self) -> usize {
        self.inner.send_capacity()
    }
}

pub struct Collector {
    auth: Vec<Auth>,
    secrets: Arc<Zeroizing<Vec<Vec<u8>>>>,
    port: u16,
    timeout: Duration,
    retry: Retry,
    ipv4: Option<RunningUdpEndpoint>,
    ipv6: Option<RunningUdpEndpoint>,
    rate: Arc<Rate>,
}

#[derive(Default)]
pub struct Credentials {
    pub community: Zeroizing<String>,
    pub authentication: Zeroizing<String>,
    pub privacy: Zeroizing<String>,
}

impl Collector {
    pub async fn new(
        profile: &Profile,
        credentials: &Credentials,
        settings: &General,
        rate: Arc<Rate>,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<Self> {
        let mut auth = Vec::new();
        let mut secrets = Zeroizing::new(Vec::new());
        for version in &profile.snmp_versions {
            auth.push(match version {
                Version::V2c => {
                    let value = secret(
                        &credentials.community,
                        profile.community_env.as_deref(),
                        1,
                        255,
                    )?;
                    let auth = Auth::v2c(value.to_vec());
                    secrets.push(value.to_vec());
                    auth
                }
                Version::V3 => {
                    let user = profile
                        .username
                        .as_deref()
                        .context("missing SNMPv3 username")?;
                    let pass = secret(
                        &credentials.authentication,
                        profile.auth_password_env.as_deref(),
                        8,
                        1024,
                    )?;
                    let privacy = secret(
                        &credentials.privacy,
                        profile.privacy_password_env.as_deref(),
                        8,
                        1024,
                    )?;
                    let auth_protocol = match profile.auth_protocol {
                        AuthAlgorithm::Sha1 => AuthProtocol::Sha1,
                        AuthAlgorithm::Sha256 => AuthProtocol::Sha256,
                    };
                    let config = match profile.security_level {
                        SecurityLevel::AuthPriv => UsmConfig::new(user.to_owned()).auth_priv(
                            auth_protocol,
                            pass.as_slice(),
                            PrivProtocol::Aes128,
                            privacy.as_slice(),
                        ),
                    }
                    .map_err(|_| anyhow::anyhow!("invalid SNMPv3 authPriv configuration"))?;
                    secrets.push(pass.to_vec());
                    secrets.push(privacy.to_vec());
                    config.into()
                }
            });
        }
        let ipv4 = if ipv4 {
            Some(
                UdpEndpoint::spawn("0.0.0.0:0")
                    .await
                    .context("bind SNMP IPv4 socket")?,
            )
        } else {
            None
        };
        let ipv6 = if ipv6 {
            Some(
                UdpEndpoint::spawn("[::]:0")
                    .await
                    .context("bind SNMP IPv6 socket")?,
            )
        } else {
            None
        };
        Ok(Self {
            auth,
            secrets: Arc::new(secrets),
            port: profile.port,
            rate,
            ipv4,
            ipv6,
            timeout: Duration::from_millis(settings.default_timeout_ms),
            retry: Retry::fixed(settings.retries, Duration::ZERO)
                .context("invalid SNMP retry count")?,
        })
    }

    pub fn sessions(
        &self,
        ip: IpAddr,
        stop: &watch::Receiver<bool>,
    ) -> Result<Vec<Session>, Failure> {
        let transport = if ip.is_ipv4() { &self.ipv4 } else { &self.ipv6 };
        let transport = transport
            .as_ref()
            .ok_or(Failure::Issue(IssueKind::InternalError))?;
        self.auth
            .iter()
            .map(|auth| {
                let handle = transport
                    .handle(SocketAddr::new(ip, self.port))
                    .map_err(|e| classify(&e))?;
                let client = ClientBuilder::new(auth.clone())
                    .request_timeout(self.timeout)
                    .retry(self.retry.clone())
                    .build_with_transport(RatedUdp {
                        inner: handle.strict_source(true),
                        rate: self.rate.clone(),
                    })
                    .map_err(|e| classify(&e))?;
                Ok(Session {
                    client,
                    stop: stop.clone(),
                    secrets: self.secrets.clone(),
                })
            })
            .collect()
    }
}

fn secret(
    supplied: &str,
    variable: Option<&str>,
    minimum: usize,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if !supplied.is_empty() {
        ensure!(
            (minimum..=maximum).contains(&supplied.len()),
            "credential must contain {minimum}–{maximum} bytes"
        );
        return Ok(Zeroizing::new(supplied.as_bytes().to_vec()));
    }
    let variable = variable.context("credential environment variable is not configured")?;
    let value = Zeroizing::new(
        std::env::var(variable)
            .map_err(|_| anyhow::anyhow!("set {variable} to a UTF-8 value"))?
            .into_bytes(),
    );
    ensure!(
        (minimum..=maximum).contains(&value.len()),
        "invalid credential length in {variable}"
    );
    Ok(value)
}

pub struct Session {
    client: Client<RatedUdp>,
    stop: watch::Receiver<bool>,
    secrets: Arc<Zeroizing<Vec<Vec<u8>>>>,
}

impl Session {
    async fn run(
        &self,
        operation: impl Future<Output = async_snmp::Result<Vec<VarBind>>>,
    ) -> Result<Vec<Binding>, Failure> {
        let mut stop = self.stop.clone();
        let values = tokio::select! {
            biased;
            _ = cancelled(&mut stop) => return Err(Failure::Cancelled),
            response = operation => response.map_err(|error| classify(&error))?,
        };
        Ok(values
            .into_iter()
            .map(|value| convert(value, &self.secrets))
            .collect())
    }
}

impl SnmpClient for Session {
    async fn get(&self, oids: &[Vec<u32>]) -> Result<Vec<Binding>, Failure> {
        let oids: Vec<_> = oids
            .iter()
            .map(|oid| Oid::new(oid.iter().copied()))
            .collect();
        self.run(async { Ok(self.client.get_many(&oids).await?.varbinds) })
            .await
    }

    async fn next(&self, oid: &[u32]) -> Result<Vec<Binding>, Failure> {
        let oid = Oid::new(oid.iter().copied());
        self.run(async { Ok(self.client.get_next(&oid).await?.varbinds) })
            .await
    }

    async fn bulk(&self, oid: &[u32], count: u32) -> Result<Vec<Binding>, Failure> {
        let oid = Oid::new(oid.iter().copied());
        self.run(async { Ok(self.client.get_bulk(&[oid], 0, count).await?.varbinds) })
            .await
    }
}

fn is_binary_oid(oid: &[u32]) -> bool {
    use crate::mib;
    let col = |prefix: &[u32], columns: &[u32]| {
        oid.strip_prefix(prefix)
            .and_then(|rest| rest.first())
            .is_some_and(|column| columns.contains(column))
    };
    col(mib::IF, &[6])
        || col(mib::VLAN_CURRENT, &[4, 5])
        || col(mib::VLAN_STATIC, &[2, 4])
        || col(mib::LLDP_LOCAL, &[6])
        || col(mib::LLDP_REMOTE, &[12])
        || col(mib::IP_NEIGHBOR, &[4])
        || col(mib::ARP, &[2])
}

fn contains_secret(value: &[u8], secrets: &[Vec<u8>]) -> bool {
    secrets.iter().any(|secret| {
        if secret.len() >= 8 {
            value
                .windows(secret.len())
                .any(|window| window == secret.as_slice())
        } else {
            value == secret.as_slice()
        }
    })
}

fn convert(binding: VarBind, secrets: &[Vec<u8>]) -> Binding {
    let oid = binding.oid.arcs().to_vec();
    let value = match binding.value {
        Value::Integer(value) => Data::Integer(value.into()),
        Value::Counter32(value)
        | Value::Gauge32(value)
        | Value::UInteger32(value)
        | Value::TimeTicks(value) => Data::Unsigned(value.into()),
        Value::Counter64(value) => Data::Unsigned(value),
        Value::OctetString(value) | Value::Opaque(value) | Value::Nsap(value) => {
            if !is_binary_oid(&oid) && contains_secret(&value, secrets) {
                Data::Redacted
            } else {
                Data::Octets(value.to_vec())
            }
        }
        Value::ObjectIdentifier(value) => Data::Oid(value.to_string()),
        Value::IpAddress(value) => Data::Ip(value.into()),
        Value::NoSuchObject | Value::NoSuchInstance => Data::Missing,
        Value::EndOfMibView => Data::End,
        _ => Data::Null,
    };
    Binding { oid, value }
}

pub fn io_issue(error: &io::Error) -> IssueKind {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => IssueKind::ConnectionRefused,
        io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::AddrNotAvailable => IssueKind::NoRoute,
        io::ErrorKind::TimedOut => IssueKind::Timeout,
        _ => IssueKind::InternalError,
    }
}

fn classify(error: &Error) -> Failure {
    let kind = match error.exchange_source() {
        Error::Network { source, .. } => io_issue(source),
        Error::Snmp { status, .. } => match status {
            ErrorStatus::TooBig => return Failure::TooBig,
            ErrorStatus::NoSuchName => IssueKind::UnsupportedOid,
            ErrorStatus::NoAccess | ErrorStatus::AuthorizationError => IssueKind::AccessDenied,
            _ => IssueKind::MalformedResponse,
        },
        error => match error.kind() {
            ErrorKind::Timeout | ErrorKind::ConstructionTimeout => IssueKind::Timeout,
            ErrorKind::Auth | ErrorKind::Report | ErrorKind::Privacy => {
                IssueKind::AuthenticationFailure
            }
            ErrorKind::Decode | ErrorKind::MalformedResponse | ErrorKind::ResponseShape => {
                IssueKind::MalformedResponse
            }
            _ => IssueKind::InternalError,
        },
    };
    Failure::Issue(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_community_does_not_redact_unrelated_text_or_binary_macs() {
        let secrets = vec![
            b"ro".to_vec(),
            b"1".to_vec(),
            b"\x02\x10\x20\x30\x40\x50".to_vec(),
        ];

        let descr = VarBind::new(
            Oid::new([1, 3, 6, 1, 2, 1, 1, 1, 0]),
            Value::OctetString(Bytes::from_static(b"Router Broadcom Port 1")),
        );
        assert_eq!(
            convert(descr, &secrets).value,
            Data::Octets(b"Router Broadcom Port 1".to_vec())
        );

        let exact_short = VarBind::new(
            Oid::new([1, 3, 6, 1, 2, 1, 1, 1, 0]),
            Value::OctetString(Bytes::from_static(b"ro")),
        );
        assert_eq!(convert(exact_short, &secrets).value, Data::Redacted);

        let mac = VarBind::new(
            Oid::new([1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 7]),
            Value::OctetString(Bytes::from_static(b"\x02\x10\x20\x30\x40\x50")),
        );
        assert_eq!(
            convert(mac, &secrets).value,
            Data::Octets(vec![0x02, 0x10, 0x20, 0x30, 0x40, 0x50])
        );

        let long_secret = vec![b"super-secret-auth".to_vec()];
        let leaked = VarBind::new(
            Oid::new([1, 3, 6, 1, 2, 1, 1, 1, 0]),
            Value::OctetString(Bytes::from_static(b"prefix super-secret-auth suffix")),
        );
        assert_eq!(convert(leaked, &long_secret).value, Data::Redacted);
    }
}
