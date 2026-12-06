use crate::{
    config::Discovery,
    control::{Rate, cancelled},
    model::{Asset, IssueKind},
    snmp::io_issue,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    process::Stdio,
    time::Duration,
};
use tokio::{net::TcpStream, process::Command, sync::watch, time::timeout};

pub async fn probe(
    ip: IpAddr,
    settings: &Discovery,
    limit: Duration,
    rate: &Rate,
    mut stop: watch::Receiver<bool>,
) -> Asset {
    let mut result = Asset::for_ip(ip);
    if settings.icmp_enabled {
        let response = tokio::select! {
            biased;
            _ = cancelled(&mut stop) => return result,
            ping = ping(ip, limit, rate) => ping,
        };
        match response {
            Ok(answer) => {
                result.icmp = Some(answer);
                result.responsive = answer;
            }
            Err(error) => result.issue("ICMP", io_issue(&error)),
        }
    }
    for &port in &settings.tcp_ports {
        let response = tokio::select! {
            biased;
            _ = cancelled(&mut stop) => return result,
            response = tcp(ip, port, limit, rate) => response,
        };
        match response {
            Ok(()) => {
                result.tcp_open.push(port);
                result.responsive = true;
            }
            Err(kind) => {
                if kind == IssueKind::ConnectionRefused {
                    result.responsive = true;
                }
                result.issue(format!("TCP {port}"), kind);
            }
        }
    }
    result
}

async fn tcp(ip: IpAddr, port: u16, limit: Duration, rate: &Rate) -> Result<(), IssueKind> {
    let _permit = rate.wait().await;
    timeout(limit, TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .map_err(|_| IssueKind::Timeout)?
        .map(drop)
        .map_err(|error| io_issue(&error))
}

#[cfg(windows)]
fn ping_command(ip: IpAddr, limit: Duration) -> Command {
    let executable = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .map_or_else(
            || "ping.exe".into(),
            |root| root.join("System32").join("PING.EXE"),
        );
    let mut command = Command::new(executable);
    command
        .args([if ip.is_ipv4() { "-4" } else { "-6" }, "-n", "1", "-w"])
        .arg(limit.as_millis().to_string())
        .arg(ip.to_string());
    command
}

#[cfg(not(windows))]
fn ping_command(ip: IpAddr, limit: Duration) -> Command {
    let mut command = Command::new("ping");
    command
        .args([
            if ip.is_ipv4() { "-4" } else { "-6" },
            "-n",
            "-c",
            "1",
            "-W",
        ])
        .arg(format!("{:.3}", limit.as_secs_f64()))
        .arg(ip.to_string());
    command
}

async fn ping(ip: IpAddr, limit: Duration, rate: &Rate) -> io::Result<bool> {
    let _permit = rate.wait().await;
    let mut command = ping_command(ip, limit);
    command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match timeout(limit + Duration::from_millis(250), command.output()).await {
        Ok(Ok(output)) => {
            if output.status.code().is_some_and(|code| code > 1) {
                return Err(io::Error::other("ping failed to run"));
            }
            // Windows IPv4 ping can exit successfully after an ICMP error;
            // only an echo reply contains a TTL value.
            if cfg!(windows) && ip.is_ipv4() {
                Ok(output.status.success()
                    && output
                        .stdout
                        .windows(4)
                        .any(|s| s.eq_ignore_ascii_case(b"ttl=")))
            } else {
                Ok(output.status.success())
            }
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Ok(false),
    }
}
