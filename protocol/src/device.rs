//! Messages between a user's device (the background agent) and the manager.
//!
//! * **Linking** (HTTP, JSON): the desktop app starts a link, opens the browser so the
//!   user can sign in and approve it, and polls until it receives a device token.
//! * **Session** (WebSocket `/device/ws`, JSON text frames): the agent authenticates
//!   with its token, receives the forwards configured in the dashboard, and reports
//!   their live state.

use serde::{Deserialize, Serialize};

use crate::Protocol;

pub const DEVICE_PROTOCOL_VERSION: u32 = 1;

/// Agent capability (in `Hello.features`): answers `Ping` with `Pong` (the Latency tool).
pub const AGENT_FEATURE_LATENCY: &str = "latency";
/// Agent capability: answers `Diagnose` with `Diagnosis` (the Troubleshoot tool).
pub const AGENT_FEATURE_DIAGNOSE: &str = "diagnose";

// ---------------------------------------------------------------- linking

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStartRequest {
    pub device_name: String,
    pub platform: String,
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStartResponse {
    /// Goes in the browser URL (`/#/link/<link_id>`). Not secret on its own.
    pub link_id: String,
    /// Known only to the app; required to collect the device token.
    pub poll_secret: String,
    /// Shown in both the app and the browser so the user can check they match.
    pub user_code: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkPollRequest {
    pub link_id: String,
    pub poll_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LinkPollResponse {
    Pending,
    Approved { device_id: String, device_token: String, device_name: String, username: String },
    Denied,
    Expired,
}

// ---------------------------------------------------------------- session

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceToManager {
    Hello {
        version: u32,
        token: String,
        agent_version: String,
        platform: String,
        hostname: String,
        /// Optional extras this agent supports (`AGENT_FEATURE_*`). Older agents send none.
        #[serde(default)]
        features: Vec<String>,
    },
    Status {
        forwards: Vec<ForwardReport>,
        /// The agent found a newer matching package. Older agents omit this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        update_available: Option<String>,
    },
    /// Answer to `Ping`, sent straight away (the manager times the round trip).
    Pong { id: u64, paths: Vec<PathLatency> },
    /// Answer to `Diagnose`.
    Diagnosis { id: u64, report: DiagnosisReport },
}

/// What the agent can see from this computer, for the Troubleshoot tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosisReport {
    /// Which local addresses forwards may reach, in words.
    pub local_policy: String,
    pub forwards: Vec<ForwardDiagnosis>,
    /// One per hosting server this device is using.
    pub servers: Vec<ServerDiagnosis>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForwardDiagnosis {
    pub forward_id: String,
    pub protocol: Protocol,
    pub local_addr: String,
    /// `None` when the manager asked to skip the local check.
    pub local: Option<LocalCheck>,
    /// Connections (TCP) or new flows (UDP) that arrived from the hosting server for
    /// this forward, whether or not the local service then accepted them.
    pub arrived: u64,
    /// Most recent problem handing a connection to the local service.
    pub last_error: Option<String>,
}

/// Trying the local service directly from the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalCheck {
    /// `reachable`, `refused`, `timeout`, `no_reply` (UDP: sent, nothing came back, which
    /// many UDP services do), `not_allowed` (outside the device's local policy),
    /// `unresolved` or `error`.
    pub outcome: String,
    pub detail: Option<String>,
    pub ms: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerDiagnosis {
    pub forward_ids: Vec<String>,
    /// QUIC address the agent dials.
    pub address: String,
    pub connected: bool,
    pub rtt_us: Option<u64>,
    /// Why it isn't connected (last error), if it isn't.
    pub error: Option<String>,
}

/// This device's connection to one hosting server, as measured by QUIC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathLatency {
    /// Forwards running over this connection.
    pub forward_ids: Vec<String>,
    /// Current (smoothed) round-trip time in microseconds; `None` while not connected.
    pub rtt_us: Option<u64>,
    /// Lowest round-trip time seen on this connection, in microseconds.
    pub min_rtt_us: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ManagerToDevice {
    Welcome { device_id: String, device_name: String, username: String },
    /// Token unknown or device removed. The agent should stop and ask to be linked again.
    Rejected { reason: String },
    /// Full desired state; replaces any previous config.
    Config { forwards: Vec<ForwardSpec> },
    /// Only sent to agents advertising `AGENT_FEATURE_LATENCY`; older agents ignore
    /// unknown messages anyway.
    Ping { id: u64 },
    /// Only sent to agents advertising `AGENT_FEATURE_DIAGNOSE`. `skip_local`: just
    /// report counters and connections (a quick second look after a test connection).
    Diagnose {
        id: u64,
        #[serde(default)]
        skip_local: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardSpec {
    pub forward_id: String,
    pub name: String,
    pub protocol: Protocol,
    /// Local service, e.g. `127.0.0.1:25565`. The agent checks it against its local policy.
    pub local_addr: String,
    /// 0 = any. After the first assignment the manager sends the assigned port, so it stays stable.
    pub requested_port: u16,
    pub server_name: String,
    /// Hosting server QUIC address (`host:port`), or `None` while that server is offline.
    pub server_address: Option<String>,
    /// Host part of the public address users share.
    pub public_host: Option<String>,
    /// Expected SHA-256 (hex) of the hosting server's certificate. When set the agent
    /// refuses any other certificate.
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardState {
    /// Hosting server offline / unknown.
    Waiting,
    Connecting,
    Online,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardReport {
    pub forward_id: String,
    pub state: ForwardState,
    pub public_port: Option<u16>,
    pub error: Option<String>,
    pub active: u64,
    pub total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub dropped: u64,
}
