use crate::{
    config::{Config, Profile},
    control::{Rate, cancelled},
    inventory::{inventory, issue},
    model::{Asset, IssueKind},
    probes::probe,
    snmp::{Collector, Credentials, Failure},
    storage::{Collected, Store},
    targets::TargetPlan,
};
use anyhow::Result;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet};

const BATCH_SIZE: usize = 8;

#[derive(Clone, Copy, Default)]
pub struct ScanProgress {
    pub checked: usize,
    pub responsive: usize,
    pub snmp: usize,
    pub saving: bool,
}

#[derive(Clone, Default)]
pub struct ScanControl {
    stop: watch::Sender<bool>,
    progress: watch::Sender<ScanProgress>,
}

impl ScanControl {
    pub fn cancel(&self) {
        self.stop.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.stop.borrow()
    }

    pub fn progress(&self) -> ScanProgress {
        *self.progress.borrow()
    }
}

pub async fn run(
    store: &mut Store,
    targets: &TargetPlan,
    config: Config,
    profile: Option<&Profile>,
) -> Result<(i64, bool)> {
    let control = ScanControl::default();
    let credentials = Credentials::default();
    let scan = run_controlled(
        store,
        targets,
        config,
        profile.map(|p| (p, &credentials)),
        &control,
    );
    tokio::pin!(scan);
    tokio::select! {
        result = &mut scan => result,
        signal = tokio::signal::ctrl_c() => {
            control.cancel();
            let result = scan.await;
            signal?;
            result
        }
    }
}

pub async fn run_controlled(
    store: &mut Store,
    targets: &TargetPlan,
    config: Config,
    access: Option<(&Profile, &Credentials)>,
    control: &ScanControl,
) -> Result<(i64, bool)> {
    let rate = Arc::new(Rate::new(
        config.general.requests_per_second,
        config.general.concurrency,
    ));
    let collector = if let Some((profile, credentials)) = access {
        Some(Arc::new(
            Collector::new(
                profile,
                credentials,
                &config.general,
                rate.clone(),
                targets.addresses.iter().any(IpAddr::is_ipv4),
                targets.addresses.iter().any(IpAddr::is_ipv6),
            )
            .await?,
        ))
    } else {
        None
    };
    let scan = db_blocking(|| store.start(targets))?;
    let config = Arc::new(config);
    let mut listen = control.stop.subscribe();

    let mut pending = targets.addresses.iter().copied();
    let mut jobs = JoinSet::new();
    let mut batch = Vec::new();
    let mut stopping = control.is_cancelled();
    let mut worker_error = None;
    loop {
        stopping |= control.is_cancelled();
        while !stopping && jobs.len() < config.general.concurrency {
            let Some(ip) = pending.next() else { break };
            jobs.spawn(collect(
                ip,
                config.clone(),
                collector.clone(),
                rate.clone(),
                listen.clone(),
            ));
        }
        if jobs.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            () = cancelled(&mut listen), if !stopping => stopping = true,
            completed = jobs.join_next() => {
                match completed {
                    Some(Ok(device)) => {
                        control.progress.send_modify(|progress| {
                            progress.checked += 1;
                            progress.responsive += usize::from(device.asset.responsive);
                            progress.snmp += usize::from(device.asset.snmp);
                        });
                        batch.push(device);
                    }
                    Some(Err(error)) => {
                        stopping = true;
                        control.cancel();
                        worker_error = Some(error.into());
                    }
                    None => break,
                }
                if batch.len() >= BATCH_SIZE {
                    db_blocking(|| store.save_targets(scan, &batch))?;
                    batch.clear();
                }
            }
        }
    }
    control
        .progress
        .send_modify(|progress| progress.saving = true);
    db_blocking(|| store.save_targets(scan, &batch))?;
    db_blocking(|| store.finish(scan, stopping))?;
    if let Some(error) = worker_error {
        return Err(error);
    }
    Ok((scan, stopping))
}

fn db_blocking<T>(operation: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::current().runtime_flavor()
        == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(operation)
    } else {
        operation()
    }
}

async fn collect(
    ip: IpAddr,
    settings: Arc<Config>,
    collector: Option<Arc<Collector>>,
    rate: Arc<Rate>,
    stop: watch::Receiver<bool>,
) -> Collected {
    let probes = probe(
        ip,
        &settings.discovery,
        Duration::from_millis(settings.general.default_timeout_ms),
        &rate,
        stop.clone(),
    );
    let poll = async {
        let mut asset = Asset::for_ip(ip);
        let mut raw = vec![];
        if let Some(collector) = collector {
            match collector.sessions(ip, &stop) {
                Ok(sessions) => {
                    let count = sessions.len();
                    for (attempt, session) in sessions.into_iter().enumerate() {
                        let issue_start = asset.issues.len();
                        let (records, failure) =
                            inventory(&session, &mut asset, &settings.discovery).await;
                        raw = records;
                        // Version fallback is limited to transport failure and only
                        // uses versions explicitly listed in the selected profile.
                        let retry_next = matches!(
                            failure,
                            Some(Failure::Issue(
                                IssueKind::Timeout
                                    | IssueKind::ConnectionRefused
                                    | IssueKind::NoRoute
                            ))
                        ) && attempt + 1 < count;
                        if retry_next {
                            asset.issues.truncate(issue_start);
                            continue;
                        }
                        break;
                    }
                }
                Err(failure) => {
                    if let Some(kind) = issue(failure) {
                        asset.issue("SNMP session", kind);
                    }
                }
            }
        }
        Collected { asset, raw }
    };
    let (probes, mut result) = tokio::join!(probes, poll);
    result.asset.icmp = probes.icmp;
    result.asset.responsive |= probes.responsive;
    result.asset.tcp_open = probes.tcp_open;
    result.asset.issues.extend(probes.issues);
    if !result.asset.responsive && !*stop.borrow() {
        result
            .asset
            .issue("reachability not confirmed", IssueKind::DeviceUnreachable);
    }
    tracing::debug!(target: "netmapper::discovery", %ip, responsive = result.asset.responsive, snmp = result.asset.snmp, "target collected");
    result
}
