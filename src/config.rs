use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const HARD_TARGET_LIMIT: usize = 65_536;
pub const EXAMPLE: &str = include_str!("../netmapper.example.toml");

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub discovery: Discovery,
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    pub database: PathBuf,
    pub log_level: String,
    pub default_timeout_ms: u64,
    pub retries: u32,
    pub concurrency: usize,
    pub requests_per_second: u32,
    pub default_profile: Option<String>,
}

impl Default for General {
    fn default() -> Self {
        Self {
            database: "netmapper.db".into(),
            log_level: "info".into(),
            default_timeout_ms: 1500,
            retries: 1,
            concurrency: 16,
            requests_per_second: 100,
            default_profile: None,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub icmp_enabled: bool,
    pub tcp_ports: BTreeSet<u16>,
    pub snmp_enabled: bool,
    pub max_targets: usize,
    pub allow_large_scans: bool,
    pub max_table_entries: usize,
    pub store_raw: bool,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            icmp_enabled: true,
            tcp_ports: BTreeSet::new(),
            snmp_enabled: true,
            max_targets: 4096,
            allow_large_scans: false,
            max_table_entries: 50_000,
            store_raw: false,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub snmp_versions: Vec<Version>,
    #[serde(default = "snmp_port")]
    pub port: u16,
    pub community_env: Option<String>,
    pub username: Option<String>,
    pub auth_password_env: Option<String>,
    pub privacy_password_env: Option<String>,
    #[serde(default)]
    pub security_level: SecurityLevel,
    #[serde(default)]
    pub auth_protocol: AuthAlgorithm,
}

fn snmp_port() -> u16 {
    161
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V2c,
    V3,
}

impl Version {
    pub fn label(self) -> &'static str {
        match self {
            Self::V2c => "v2c",
            Self::V3 => "v3 authPriv",
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
pub enum SecurityLevel {
    #[default]
    #[serde(rename = "authPriv")]
    AuthPriv,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthAlgorithm {
    Sha1,
    #[default]
    Sha256,
}

impl Config {
    pub fn protocols(&self, profile: Option<&Profile>) -> Result<Vec<String>> {
        let mut protocols = vec![];
        if self.discovery.icmp_enabled {
            protocols.push("ICMP".into());
        }
        if !self.discovery.tcp_ports.is_empty() {
            let ports: Vec<_> = self
                .discovery
                .tcp_ports
                .iter()
                .map(u16::to_string)
                .collect();
            protocols.push(format!("TCP connect [{}]", ports.join(",")));
        }
        if let Some(profile) = profile {
            ensure!(
                self.discovery.snmp_enabled,
                "the selected profile requires discovery.snmp_enabled"
            );
            let versions: Vec<_> = profile
                .snmp_versions
                .iter()
                .map(|version| version.label())
                .collect();
            protocols.push(format!(
                "SNMP {} UDP/{}",
                versions.join(" → "),
                profile.port
            ));
        }
        ensure!(
            !protocols.is_empty(),
            "enable ICMP, explicitly configure TCP ports or select an SNMP profile"
        );
        Ok(protocols)
    }
    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path).with_context(|| {
            format!(
                "cannot read {} (create it with netmapper init)",
                path.display()
            )
        })?;
        let config: Self = toml::from_str(&contents).map_err(|error: toml::de::Error| {
            let line = error.span().map_or(1, |span| {
                contents.as_bytes()[..span.start]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1
            });
            anyhow::anyhow!(
                "invalid configuration at {}:{line}; see the example configuration",
                path.display()
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let general = &self.general;
        ensure!(
            !general.database.as_os_str().is_empty(),
            "general.database cannot be empty"
        );
        ensure!(
            matches!(
                general.log_level.as_str(),
                "off" | "error" | "warn" | "info" | "debug" | "trace"
            ),
            "invalid general.log_level"
        );
        ensure!(
            (10..=120_000).contains(&general.default_timeout_ms),
            "timeout must be 10–120000 ms"
        );
        ensure!(general.retries <= 5, "retries must be 0–5");
        ensure!(
            (1..=128).contains(&general.concurrency),
            "concurrency must be 1–128"
        );
        ensure!(
            (1..=1000).contains(&general.requests_per_second),
            "request rate must be 1–1000 per second"
        );
        ensure!(
            (1..=HARD_TARGET_LIMIT).contains(&self.discovery.max_targets),
            "max_targets must be 1–{HARD_TARGET_LIMIT}"
        );
        ensure!(
            (1..=250_000).contains(&self.discovery.max_table_entries),
            "max_table_entries must be 1–250000"
        );
        ensure!(
            !self.discovery.tcp_ports.contains(&0) && self.discovery.tcp_ports.len() <= 16,
            "configure at most 16 nonzero TCP ports"
        );
        if let Some(name) = &general.default_profile {
            ensure!(
                self.profiles.contains_key(name),
                "general.default_profile does not exist"
            );
        }
        for profile in self.profiles.values() {
            profile.validate()?;
        }
        Ok(())
    }

    pub fn profile(&self, name: Option<&str>) -> Result<Option<&Profile>> {
        let Some(name) = name.or(self.general.default_profile.as_deref()) else {
            return Ok(None);
        };
        ensure!(
            self.discovery.snmp_enabled,
            "the selected profile requires discovery.snmp_enabled"
        );
        Ok(Some(
            self.profiles.get(name).context("unknown SNMP profile")?,
        ))
    }

    pub fn database(&self, config_path: &Path) -> Result<PathBuf> {
        let path = &self.general.database;
        if let Ok(relative) = path.strip_prefix("~") {
            return Ok(home()?.join(relative));
        }
        if path.is_absolute() {
            return Ok(path.clone());
        }
        Ok(config_path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(path))
    }
}

impl Profile {
    fn validate(&self) -> Result<()> {
        ensure!(self.port > 0, "SNMP port must be nonzero");
        let versions: BTreeSet<_> = self.snmp_versions.iter().collect();
        ensure!(
            !versions.is_empty() && versions.len() == self.snmp_versions.len(),
            "set the SNMP versions explicitly without duplicates"
        );
        if versions.contains(&Version::V2c) {
            validate_env(self.community_env.as_deref(), "community_env")?;
        }
        if versions.contains(&Version::V3) {
            ensure!(
                self.username
                    .as_ref()
                    .is_some_and(|user| !user.trim().is_empty() && user.len() <= 32),
                "SNMPv3 requires a username of 1–32 bytes"
            );
            validate_env(self.auth_password_env.as_deref(), "auth_password_env")?;
            validate_env(self.privacy_password_env.as_deref(), "privacy_password_env")?;
        }
        Ok(())
    }
}

fn validate_env(field: Option<&str>, name: &str) -> Result<()> {
    ensure!(
        field.is_some_and(|key| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }),
        "profile requires an environment variable name in {name}"
    );
    Ok(())
}

fn home() -> Result<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .context("home directory is unavailable")
}

pub fn default_path() -> Result<PathBuf> {
    let variable = if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "XDG_CONFIG_HOME"
    };
    let root = match std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(path) => path,
        None => home()?.join(if cfg!(windows) {
            "AppData/Local"
        } else {
            ".config"
        }),
    };
    Ok(root.join("netmapper").join("config.toml"))
}

pub fn init(path: &Path) -> Result<bool> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(EXAMPLE.as_bytes())?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => bail!("cannot create {}: {error}", path.display()),
    }
}
