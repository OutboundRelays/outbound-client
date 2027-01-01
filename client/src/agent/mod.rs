//! The background agent: keeps this device connected to the manager, runs the
//! forwards configured in the dashboard, and writes a status file the desktop app reads.

pub mod cli;
pub mod service;
pub mod tunnels;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use outbound_protocol::device::{DeviceToManager, ManagerToDevice, AGENT_FEATURE_DIAGNOSE, AGENT_FEATURE_LATENCY, DEVICE_PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::Message;

use crate::backend::LocalPolicy;
use tunnels::{LocalForward, Tunnels};

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const STATUS_INTERVAL: Duration = Duration::from_secs(2);
const MIN_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REJECTED_BACKOFF: Duration = Duration::from_secs(5 * 60);

/// What the installer writes and the service reads. Contains the device secret, so it
/// is only readable by administrators and the service account.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub manager_url: String,
    pub device_id: String,
    pub device_token: String,
    /// Allow forwards to other machines on the local network (default: this computer only).
    #[serde(default)]
    pub allow_lan: bool,
}

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig").field("allow_lan", &self.allow_lan).finish_non_exhaustive()
    }
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Self = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.manager_url = crate::link::base(&cfg.manager_url)?;
        Ok(cfg)
    }

    pub fn policy(&self) -> LocalPolicy {
        if self.allow_lan {
            LocalPolicy::AllowLan
        } else {
            LocalPolicy::LoopbackOnly
        }
    }
}

/// Written every couple of seconds for the desktop app. No secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentStatus {
    pub updated_at: i64,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_available: Option<String>,
    pub manager_url: String,
    /// `connecting`, `connected`, `retrying` or `rejected`.
    pub manager_state: String,
    pub manager_detail: Option<String>,
    pub device_name: Option<String>,
    pub username: Option<String>,
    pub allow_lan: bool,
    pub forwards: Vec<LocalForward>,
}

impl AgentStatus {
    pub fn read(path: &Path) -> Option<Self> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }

    /// The service writes every 2 s; anything much older means it isn't running.
    pub fn is_fresh(&self) -> bool {
        unix_now() - self.updated_at < 15
    }
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ---------------------------------------------------------------- paths

#[cfg(windows)]
pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join("Outbound")
}

pub fn default_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        data_dir().join("agent.json")
    }
    #[cfg(target_os = "macos")]
    { service::macos::data_dir().join("agent.json") }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        // systemd's LoadCredential= hands the service a private copy.
        match std::env::var_os("CREDENTIALS_DIRECTORY") {
            Some(dir) => PathBuf::from(dir).join("agent.json"),
            None => PathBuf::from("/etc/outbound/agent.json"),
        }
    }
}

pub fn default_status_path() -> PathBuf {
    #[cfg(windows)]
    {
        data_dir().join("status.json")
    }
    #[cfg(target_os = "macos")]
    { service::macos::data_dir().join("status.json") }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        PathBuf::from("/run/outbound/status.json")
    }
}

fn write_status(path: &Path, status: &AgentStatus) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(status)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// `http(s)://host[:port][/]` -> `ws(s)://host[:port]/device/ws`
pub fn device_ws_url(manager_url: &str) -> Result<String> {
    let base = crate::link::base(manager_url)?;
    Ok(format!("{}/device/ws", base.replacen("http", "ws", 1)))
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn manager_transport() {
        assert_eq!(device_ws_url("https://example.test/").unwrap(), "wss://example.test/device/ws");
        assert_eq!(device_ws_url("http://127.0.0.1:8080").unwrap(), "ws://127.0.0.1:8080/device/ws");
        for bad in ["http://example.test", "http://localhost.example.test", "https://user@example.test", "https://example.test/?q=1", "https://example.test/#a"] {
            assert!(device_ws_url(bad).is_err());
        }
    }

    #[test]
    fn config_debug_omits_credentials() {
        let cfg = AgentConfig {
            manager_url: "https://example.test".into(), device_id: "id".into(), device_token: "secret-marker".into(), allow_lan: false,
        };
        assert!(!format!("{cfg:?}").contains("secret-marker"));
    }
}

// ---------------------------------------------------------------- run

struct Shared {
    tunnels: Tunnels,
    manager_state: &'static str,
    manager_detail: Option<String>,
    device_name: Option<String>,
    username: Option<String>,
}

enum End {
    Lost(anyhow::Error, bool),
    Rejected(String),
}

/// Run forever (until the caller drops the future).
pub async fn run(mut cfg: AgentConfig, status_path: Option<PathBuf>) {
    let Ok(base) = crate::link::base(&cfg.manager_url) else {
        tracing::error!("invalid or insecure manager address");
        return;
    };
    cfg.manager_url = base;
    crate::install_crypto_provider();
    let shared = Arc::new(Mutex::new(Shared {
        tunnels: Tunnels::new(cfg.policy(), Some(cfg.device_token.clone())),
        manager_state: "connecting",
        manager_detail: None,
        device_name: None,
        username: None,
    }));

    // Linux desktop and terminal packages share the same service binary.
    let desktop = cfg!(target_os = "linux") && Path::new("/usr/bin/outbound-client").is_file();
    let updates = crate::updates::monitor(&tokio::runtime::Handle::current(), &cfg.manager_url, desktop);
    let _status_writer = status_path.map(|path| {
        let updates = updates.clone();
        let (shared, manager_url) = (shared.clone(), cfg.manager_url.clone());
        AbortOnDrop(tokio::spawn(async move {
            let mut warned = false;
            let mut tick = tokio::time::interval(STATUS_INTERVAL);
            loop {
                tick.tick().await;
                let status = {
                    let s = shared.lock().unwrap();
                    AgentStatus {
                        updated_at: unix_now(),
                        version: AGENT_VERSION.into(),
                        update_available: available_update(&updates),
                        manager_url: manager_url.clone(),
                        manager_state: s.manager_state.into(),
                        manager_detail: s.manager_detail.clone(),
                        device_name: s.device_name.clone(),
                        username: s.username.clone(),
                        allow_lan: cfg.allow_lan,
                        forwards: s.tunnels.local_status(),
                    }
                };
                if let Err(e) = write_status(&path, &status) {
                    if !warned {
                        tracing::warn!(path = %path.display(), "cannot write status file: {e:#}");
                        warned = true;
                    }
                }
            }
        }))
    });

    tracing::info!(manager = %cfg.manager_url, device = %cfg.device_id, policy = cfg.policy().describe(), "agent starting");
    let mut backoff = MIN_BACKOFF;
    loop {
        let end = session(&cfg, &shared, &updates).await;
        let delay = match end {
            End::Rejected(reason) => {
                tracing::error!("manager rejected this device: {reason}");
                let mut s = shared.lock().unwrap();
                s.manager_state = "rejected";
                s.manager_detail = Some(reason);
                s.tunnels.apply(Vec::new()); // removed from the account: stop forwarding
                REJECTED_BACKOFF
            }
            End::Lost(e, was_connected) => {
                if was_connected {
                    backoff = MIN_BACKOFF;
                }
                tracing::warn!("manager connection lost: {e:#}; retrying in {}s", backoff.as_secs());
                let mut s = shared.lock().unwrap();
                s.manager_state = "retrying";
                s.manager_detail = Some(format!("{e:#}"));
                // Existing forwards keep running with the last config while the manager is away.
                let d = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                d
            }
        };
        tokio::time::sleep(delay).await;
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

pub fn platform() -> String {
    std::env::consts::OS.to_string()
}

type Releases = tokio::sync::watch::Receiver<Option<semver::Version>>;

fn available_update(updates: &Releases) -> Option<String> {
    updates.borrow().as_ref().filter(|v| crate::updates::newer(v, AGENT_VERSION)).map(ToString::to_string)
}

async fn session(cfg: &AgentConfig, shared: &Arc<Mutex<Shared>>, updates: &Releases) -> End {
    let url = match device_ws_url(&cfg.manager_url) {
        Ok(u) => u,
        Err(e) => return End::Lost(e, false),
    };
    let (mut ws, _) = match tokio_tungstenite::connect_async(url.as_str()).await {
        Ok(v) => v,
        Err(e) => return End::Lost(anyhow::anyhow!("connecting to {url}: {e}"), false),
    };
    let hello = DeviceToManager::Hello {
        version: DEVICE_PROTOCOL_VERSION,
        token: cfg.device_token.clone(),
        agent_version: AGENT_VERSION.into(),
        platform: platform(),
        hostname: hostname(),
        features: vec![AGENT_FEATURE_LATENCY.into(), AGENT_FEATURE_DIAGNOSE.into()],
    };
    if let Err(e) = send(&mut ws, &hello).await {
        return End::Lost(e, false);
    }

    drop(hello);
    let mut connected = false;
    let mut tick = tokio::time::interval(STATUS_INTERVAL);
    // Replies produced by background tasks (diagnoses take a few seconds).
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<DeviceToManager>();
    let mut jobs = tokio::task::JoinSet::new(); // dropped with the session
    let result: Result<End> = async {
        loop {
            tokio::select! {
                incoming = ws.next() => {
                    let text = match incoming {
                        None => bail!("manager closed the connection"),
                        Some(m) => match m.context("websocket error")? {
                            Message::Text(t) => t,
                            Message::Close(_) => bail!("manager closed the connection"),
                            _ => continue,
                        },
                    };
                    let msg: ManagerToDevice = match serde_json::from_str(text.as_str()) {
                        Ok(m) => m,
                        Err(e) => { tracing::warn!("ignoring unrecognised manager message: {e}"); continue; }
                    };
                    match msg {
                        ManagerToDevice::Welcome { device_name, username, .. } => {
                            connected = true;
                            tracing::info!(%device_name, %username, "connected to manager");
                            let mut s = shared.lock().unwrap();
                            s.manager_state = "connected";
                            s.manager_detail = None;
                            s.device_name = Some(device_name);
                            s.username = Some(username);
                        }
                        ManagerToDevice::Config { forwards } => {
                            tracing::info!(forwards = forwards.len(), "received config");
                            shared.lock().unwrap().tunnels.apply(forwards);
                        }
                        ManagerToDevice::Rejected { reason } => return Ok(End::Rejected(reason)),
                        ManagerToDevice::Ping { id } => {
                            let paths = shared.lock().unwrap().tunnels.latency();
                            send(&mut ws, &DeviceToManager::Pong { id, paths }).await?;
                        }
                        ManagerToDevice::Diagnose { id, skip_local } => {
                            let job = shared.lock().unwrap().tunnels.diagnosis();
                            let out = out_tx.clone();
                            if jobs.len() < 4 {
                                jobs.spawn(async move {
                                    let report = job.run(skip_local).await;
                                    let _ = out.send(DeviceToManager::Diagnosis { id, report });
                                });
                            }
                            while jobs.try_join_next().is_some() {}
                        }
                    }
                }
                Some(reply) = out_rx.recv() => send(&mut ws, &reply).await?,
                _ = tick.tick(), if connected => {
                    let forwards = shared.lock().unwrap().tunnels.reports();
                    send(&mut ws, &DeviceToManager::Status { forwards, update_available: available_update(updates) }).await?;
                }
            }
        }
    }
    .await;
    result.unwrap_or_else(|e| End::Lost(e, connected))
}

async fn send<S>(ws: &mut S, msg: &DeviceToManager) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    ws.send(Message::Text(serde_json::to_string(msg)?.into())).await.context("sending to manager")?;
    Ok(())
}

/// Tell the manager to forget this device (used on uninstall). Best effort.
pub async fn unlink(cfg: &AgentConfig) -> Result<()> {
    crate::install_crypto_provider();
    let url = format!("{}/api/device/self/unlink", crate::link::base(&cfg.manager_url)?);
    let resp =
        crate::link::http().post(url).bearer_auth(&cfg.device_token).header("X-Requested-With", "outbound").timeout(Duration::from_secs(10)).send().await?;
    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::UNAUTHORIZED {
        bail!("manager returned {}", resp.status());
    }
    Ok(())
}
