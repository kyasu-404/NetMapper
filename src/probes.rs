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
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
        .creation_flags(CREATE_NO_WINDOW)
        .args([if ip.is_ipv4() { "-4" } else { "-6" }, "-n", "1", "-w"])
        .arg(limit.as_millis().max(1).to_string())
        .arg(ip.to_string());
    command
}

#[cfg_attr(windows, allow(dead_code))]
fn unix_timeout_arg(limit: Duration) -> String {
    if cfg!(target_os = "macos") {
        limit.as_millis().max(1).to_string()
    } else {
        // Integer seconds work across iputils, BusyBox (Alpine), and BSD ping.
        limit.as_millis().div_ceil(1000).max(1).to_string()
    }
}

#[cfg(not(windows))]
fn ping_command(ip: IpAddr, limit: Duration) -> Command {
    if cfg!(target_os = "macos") {
        let mut command = Command::new(if ip.is_ipv4() { "ping" } else { "ping6" });
        command
            .args(["-n", "-c", "1", "-W"])
            .arg(unix_timeout_arg(limit))
            .arg(ip.to_string());
        return command;
    }
    let mut command = Command::new("ping");
    command
        .args([
            if ip.is_ipv4() { "-4" } else { "-6" },
            "-n",
            "-c",
            "1",
            "-W",
        ])
        .arg(unix_timeout_arg(limit))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_timeout_argument_is_portable() {
        let unix_arg = unix_timeout_arg(Duration::from_millis(1500));
        assert!(
            !unix_arg.contains('.'),
            "fractional -W breaks BusyBox/old iputils: {unix_arg}"
        );
        assert_eq!(unix_timeout_arg(Duration::from_millis(10)), "1");

        let cmd = ping_command("192.0.2.1".parse().unwrap(), Duration::from_millis(1500));
        let args: Vec<_> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        #[cfg(not(windows))]
        {
            let w_pos = args.iter().position(|a| a == "-W").expect("-W flag");
            assert!(!args[w_pos + 1].contains('.'));
        }
        #[cfg(windows)]
        {
            assert!(args.contains(&"1500".to_string()));
            assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
        }
    }
}
