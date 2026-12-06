use anyhow::{Context, Result};
use eframe::egui;
use netmapper::{
    config::{self, Config, Profile},
    discovery::{self, ScanControl},
    export::{self, CsvTable, Format},
    report::{self, Delta},
    snmp::Credentials,
    storage::{Scan, Snapshot, Store},
    targets::TargetPlan,
};
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
    thread,
};

pub struct Project {
    pub config: Config,
    pub database: PathBuf,
}

pub struct History {
    pub scans: Vec<Scan>,
    pub snapshot: Option<Arc<Snapshot>>,
}

pub enum ResultData {
    Opened(Project, History),
    Loaded(History),
    Scanned(History, i64, bool),
    Compared(Delta),
    Exported(PathBuf),
    Imported(String),
}

pub type Receipt = mpsc::Receiver<Result<ResultData>>;

pub fn launch(
    ctx: &egui::Context,
    job: impl FnOnce() -> Result<ResultData> + Send + 'static,
) -> Result<Receipt> {
    let (sender, receiver) = mpsc::channel();
    let ctx = ctx.clone();
    thread::Builder::new()
        .name("netmapper-worker".into())
        .spawn(move || {
            let _ = sender.send(job());
            ctx.request_repaint();
        })
        .context("не удалось запустить фоновую задачу")?;
    Ok(receiver)
}

pub fn open(path: PathBuf, initialize: bool) -> Result<ResultData> {
    if initialize {
        config::init(&path)?;
    }
    let config = Config::load(&path)?;
    let database = config.database(&path)?;
    let store = Store::open(&database, initialize)?;
    Ok(ResultData::Opened(
        Project { config, database },
        history(&store, None)?,
    ))
}

pub fn load(database: PathBuf, id: Option<i64>) -> Result<ResultData> {
    let store = Store::open(&database, false)?;
    Ok(ResultData::Loaded(history(&store, id)?))
}

fn history(store: &Store, id: Option<i64>) -> Result<History> {
    let scans = store.scan_list()?;
    let selected = id.or_else(|| {
        scans
            .iter()
            .find(|scan| scan.finished_at.is_some())
            .map(|scan| scan.id)
    });
    let snapshot = selected
        .map(|id| store.snapshot(id, false, true).map(Arc::new))
        .transpose()?;
    Ok(History { scans, snapshot })
}

pub struct ScanJob {
    pub database: PathBuf,
    pub config: Config,
    pub plan: TargetPlan,
    pub profile: Option<Profile>,
    pub credentials: Credentials,
    pub control: ScanControl,
}

impl ScanJob {
    pub fn run(self) -> Result<ResultData> {
        let mut store = Store::open(&self.database, false)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (id, cancelled) = runtime.block_on(discovery::run_controlled(
            &mut store,
            &self.plan,
            self.config,
            self.profile
                .as_ref()
                .map(|profile| (profile, &self.credentials)),
            &self.control,
        ))?;
        Ok(ResultData::Scanned(
            history(&store, Some(id))?,
            id,
            cancelled,
        ))
    }
}

pub fn compare(database: PathBuf, from: i64, to: i64) -> Result<ResultData> {
    let store = Store::open(&database, false)?;
    let before = store.snapshot(from, false, false)?;
    let after = store.snapshot(to, false, false)?;
    Ok(ResultData::Compared(report::diff(&before, &after)))
}

pub fn save(
    database: PathBuf,
    path: PathBuf,
    snapshot: Arc<Snapshot>,
    format: Format,
    table: CsvTable,
    include_raw: bool,
) -> Result<ResultData> {
    let owned = if include_raw && matches!(format, Format::Json) {
        let store = Store::open(&database, false)?;
        Some(store.snapshot(snapshot.scan.id, true, true)?)
    } else {
        None
    };
    let source = owned.as_ref().unwrap_or(snapshot.as_ref());
    export::file(&path, source, format, table)
        .with_context(|| format!("не удалось записать {}", path.display()))?;
    Ok(ResultData::Exported(path))
}
