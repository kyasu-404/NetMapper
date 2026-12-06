#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use netmapper::{
    config::{self, Config},
    discovery,
    export::{self, CsvTable, Format},
    report,
    storage::Store,
    targets,
};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};
use tracing_subscriber::{filter::Targets, prelude::*};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Path to the TOML configuration.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the example configuration and initialize SQLite.
    Init,
    /// Check explicit IP targets and save a read-only inventory snapshot.
    Scan {
        /// An IP address or CIDR. May be supplied more than once.
        #[arg(long)]
        target: Vec<String>,
        /// A seed management IP. It does not expand the scope of the scan.
        #[arg(long)]
        seed: Vec<String>,
        /// A UTF-8 file of addresses or CIDRs, one per line.
        #[arg(long)]
        targets_file: Vec<PathBuf>,
        /// Named SNMP access profile.
        #[arg(long)]
        profile: Option<String>,
        /// Confirm a scan beyond the configured soft limit.
        #[arg(long)]
        allow_large: bool,
        /// Show the scan scope and enabled probes without sending traffic.
        #[arg(long)]
        dry_run: bool,
    },
    /// List saved scans.
    Scans {
        /// Finalize any interrupted scans left in the running state as cancelled.
        #[arg(long)]
        recover: bool,
    },
    /// Show discovered devices.
    Devices {
        /// Snapshot ID. Defaults to the latest finalized snapshot.
        #[arg(long, global = true)]
        scan: Option<i64>,
        #[command(subcommand)]
        command: Devices,
    },
    /// Print the topology and its evidence.
    Topology {
        #[arg(long, value_enum, default_value_t = ViewFormat::Text)]
        format: ViewFormat,
        #[arg(long)]
        scan: Option<i64>,
    },
    /// Write a snapshot to a new file.
    Export {
        #[arg(long, value_enum)]
        format: Format,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        scan: Option<i64>,
        /// Select the CSV dataset. Defaults to devices.
        #[arg(long, value_enum)]
        table: Option<CsvTable>,
        /// Include recorded SNMP varbinds in the JSON file.
        #[arg(long)]
        include_raw: bool,
    },
    /// Compare observations from two saved snapshots.
    Diff {
        /// Compare the latest two completed scans.
        #[arg(long, conflicts_with_all = ["from", "to"])]
        latest: bool,
        #[arg(long, requires = "to")]
        from: Option<i64>,
        #[arg(long, requires = "from")]
        to: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Show availability, evidence quality and errors from a snapshot.
    Doctor {
        #[arg(long)]
        scan: Option<i64>,
        #[arg(long)]
        device: Option<String>,
    },
    /// Store local labels, notes or manually documented links.
    Annotate {
        #[command(subcommand)]
        command: Annotation,
    },
}

#[derive(Subcommand)]
enum Devices {
    List,
    Show { device_id: String },
}

#[derive(Subcommand)]
enum Annotation {
    Device {
        device_id: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    Link {
        a: String,
        b: String,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long, conflicts_with = "notes")]
        remove: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ViewFormat {
    Text,
    Json,
    Dot,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(code) => code,
        Err(error) => {
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
            }) {
                return ExitCode::SUCCESS;
            }
            eprintln!("netmapper: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let path = cli.config.map_or_else(config::default_path, Ok)?;
    let initializing = matches!(cli.command, Command::Init);
    if initializing {
        config::init(&path)?;
    }
    let config = Config::load(&path)?;
    let level: tracing_subscriber::filter::LevelFilter = config.general.log_level.parse()?;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(io::stderr)
                .with_ansi(false),
        )
        .with(Targets::new().with_target("netmapper", level))
        .init();
    let database = config.database(&path)?;
    if initializing {
        Store::open(&database, true)?;
        println!("Configuration: {}", path.display());
        println!("SQLite database: {}", database.display());
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Scan {
        target,
        seed,
        targets_file,
        profile,
        allow_large,
        dry_run,
    } = cli.command
    {
        return scan(
            config,
            database,
            target,
            seed,
            targets_file,
            profile,
            allow_large,
            dry_run,
        )
        .await;
    }

    let mut store = Store::open(&database, false)?;
    let mut output = io::stdout().lock();
    match cli.command {
        Command::Scans { recover } => {
            if recover {
                let ids = store.recover_interrupted()?;
                if !ids.is_empty() {
                    eprintln!(
                        "Recovered {} interrupted scan(s): {}",
                        ids.len(),
                        export::joined(&ids)
                    );
                }
            }
            for scan in store.scan_list()? {
                writeln!(
                    output,
                    "{}\t{}\t{}\t{} targets",
                    scan.id, scan.status, scan.started_at, scan.target_count
                )?;
            }
        }
        Command::Devices { scan, command } => {
            let snapshot = store.snapshot(scan.map_or_else(|| store.latest(), Ok)?, false, true)?;
            match command {
                Devices::List => {
                    for device in snapshot.graph.devices {
                        writeln!(
                            output,
                            "{}\t{}\t{}\t{}",
                            device.id,
                            device.label,
                            export::joined(&device.addresses),
                            device.kind.as_deref().unwrap_or(if device.unknown {
                                "unknown neighbor"
                            } else {
                                ""
                            })
                        )?;
                    }
                }
                Devices::Show { device_id } => {
                    let device = snapshot
                        .graph
                        .devices
                        .iter()
                        .find(|d| d.id == device_id)
                        .context("device ID is absent from the scan")?;
                    export::json(&mut output, device)?;
                }
            }
        }
        Command::Topology { format, scan } => {
            let snapshot = store.snapshot(scan.map_or_else(|| store.latest(), Ok)?, false, true)?;
            match format {
                ViewFormat::Text => report::topology(&mut output, &snapshot)?,
                ViewFormat::Json => export::json(&mut output, &snapshot)?,
                ViewFormat::Dot => export::dot(&mut output, &snapshot)?,
            }
        }
        Command::Export {
            format,
            output,
            scan,
            table,
            include_raw,
        } => {
            ensure!(
                !include_raw || matches!(format, Format::Json),
                "--include-raw requires --format json"
            );
            ensure!(
                table.is_none() || matches!(format, Format::Csv),
                "--table requires --format csv"
            );
            let snapshot =
                store.snapshot(scan.map_or_else(|| store.latest(), Ok)?, include_raw, true)?;
            export::file(&output, &snapshot, format, table.unwrap_or_default())
                .with_context(|| format!("cannot export to {}", output.display()))?;
        }
        Command::Diff {
            latest,
            from,
            to,
            json,
        } => {
            let (from, to) = if latest || from.is_none() {
                store.latest_pair()?
            } else {
                (from.context("provide --from")?, to.context("provide --to")?)
            };
            ensure!(from != to, "choose two different scans");
            let before = store.snapshot(from, false, false)?;
            let after = store.snapshot(to, false, false)?;
            let delta = report::diff(&before, &after);
            if json {
                export::json(&mut output, &delta)?;
            } else {
                report::diff_text(&mut output, &delta)?;
            }
        }
        Command::Doctor { scan, device } => {
            let snapshot = store.snapshot(scan.map_or_else(|| store.latest(), Ok)?, false, true)?;
            report::doctor(&mut output, &snapshot, device.as_deref())?;
        }
        Command::Annotate { command } => match command {
            Annotation::Device {
                device_id,
                label,
                kind,
                notes,
            } => {
                ensure!(
                    label.is_some() || kind.is_some() || notes.is_some(),
                    "provide a label, device type or notes"
                );
                store.annotate(
                    &device_id,
                    label.as_deref(),
                    kind.as_deref(),
                    notes.as_deref(),
                )?;
            }
            Annotation::Link {
                a,
                b,
                notes,
                remove,
            } => store.manual_link(&a, &b, notes.as_deref(), remove)?,
        },
        Command::Init | Command::Scan { .. } => unreachable!(),
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn scan(
    config: Config,
    database: PathBuf,
    mut inputs: Vec<String>,
    seed: Vec<String>,
    files: Vec<PathBuf>,
    profile: Option<String>,
    allow_large: bool,
    dry_run: bool,
) -> Result<ExitCode> {
    for seed in seed {
        let ip: std::net::IpAddr = seed.parse().context("--seed requires an IP address")?;
        inputs.push(ip.to_string());
    }
    let mut file_bytes = 0;
    for file in files {
        let contents = targets::input_file(&file, &mut file_bytes)?;
        inputs.extend(targets::lines(&contents).map(str::to_owned));
    }
    let targets = targets::plan(&config, inputs.iter().map(String::as_str), allow_large)?;
    let profile = config.profile(profile.as_deref())?;
    let protocols = config.protocols(profile)?;
    eprintln!(
        "{} target(s): {}",
        targets.addresses.len(),
        targets
            .inputs
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    );
    eprintln!(
        "Protocols: {}. Limit: {} requests/s, {} in flight.",
        protocols.join("; "),
        config.general.requests_per_second,
        config.general.concurrency
    );
    if dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    let mut store = Store::open(&database, false)?;
    let (id, cancelled) = discovery::run(&mut store, &targets, config.clone(), profile).await?;
    report::scan(&mut io::stdout().lock(), &store.snapshot(id, false, false)?)?;
    Ok(if cancelled {
        ExitCode::from(130)
    } else {
        ExitCode::SUCCESS
    })
}
