//! Turns the manager's desired forwards into running tunnels.
//!
//! One [`backend`] instance per hosting server (it already handles reconnects and
//! keeps assigned ports stable); forwards are added/removed on it by key.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use outbound_protocol::device::{DiagnosisReport, ForwardDiagnosis, ForwardReport, ForwardSpec, ForwardState, PathLatency, ServerDiagnosis};
use outbound_protocol::Protocol;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::backend::{self, Command, ConnStatus, LocalPolicy, NewTunnel, SharedState, State, TunnelStatus};

struct Group {
    state: SharedState,
    tx: mpsc::UnboundedSender<Command>,
}

pub struct Tunnels {
    policy: LocalPolicy,
    auth_token: Option<String>,
    /// One backend per (hosting server address, expected certificate).
    groups: HashMap<GroupKey, Group>,
    specs: Vec<ForwardSpec>,
}

/// What the desktop app shows for one forward (written to the status file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalForward {
    pub name: String,
    pub protocol: String,
    pub local_addr: String,
    pub server_name: String,
    pub public_address: Option<String>,
    pub state: ForwardState,
    pub error: Option<String>,
}

type GroupKey = (String, Option<String>);

fn group_key(spec: &ForwardSpec) -> Option<GroupKey> {
    spec.server_address.clone().map(|a| (a, spec.server_cert_sha256.clone()))
}

fn materially_changed(a: &ForwardSpec, b: &ForwardSpec) -> bool {
    a.protocol != b.protocol || a.local_addr != b.local_addr || group_key(a) != group_key(b)
}

impl Tunnels {
    pub fn new(policy: LocalPolicy, auth_token: Option<String>) -> Self {
        Self { policy, auth_token, groups: HashMap::new(), specs: Vec::new() }
    }

    pub fn policy(&self) -> LocalPolicy {
        self.policy
    }

    /// Reconcile running tunnels with the full desired list.
    pub fn apply(&mut self, desired: Vec<ForwardSpec>) {
        let old: HashMap<String, ForwardSpec> = self.specs.drain(..).map(|s| (s.forward_id.clone(), s)).collect();

        for (id, o) in &old {
            let keep = desired.iter().find(|n| &n.forward_id == id).is_some_and(|n| !materially_changed(o, n));
            if !keep {
                self.remove(o);
            }
        }
        for n in &desired {
            match old.get(&n.forward_id) {
                Some(o) if !materially_changed(o, n) => {
                    if o.name != n.name {
                        self.rename(n);
                    }
                }
                _ => self.add(n),
            }
        }
        self.specs = desired;

        // Disconnect from hosting servers no forward uses any more.
        let used: HashSet<GroupKey> = self.specs.iter().filter_map(group_key).collect();
        self.groups.retain(|key, _| used.contains(key)); // dropping tx shuts that backend down
    }

    fn group(&self, spec: &ForwardSpec) -> Option<&Group> {
        group_key(spec).and_then(|k| self.groups.get(&k))
    }

    fn remove(&self, spec: &ForwardSpec) {
        if let Some(g) = self.group(spec) {
            let _ = g.tx.send(Command::RemoveKey(spec.forward_id.clone()));
        }
    }

    fn rename(&self, spec: &ForwardSpec) {
        if let Some(g) = self.group(spec) {
            for t in g.state.lock().unwrap().tunnels.iter_mut().filter(|t| t.key.as_deref() == Some(&spec.forward_id)) {
                t.name = spec.name.clone();
            }
        }
    }

    fn add(&mut self, spec: &ForwardSpec) {
        let Some(key) = group_key(spec) else { return };
        let (policy, token) = (self.policy, self.auth_token.clone());
        let group = self.groups.entry(key.clone()).or_insert_with(|| {
            let (addr, pin) = key;
            let state = State::new_shared_full(policy, token, pin);
            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(backend::run(state.clone(), rx));
            let _ = tx.send(Command::Connect(addr));
            Group { state, tx }
        });
        let _ = group.tx.send(Command::AddTunnel(NewTunnel {
            key: Some(spec.forward_id.clone()),
            name: spec.name.clone(),
            protocol: spec.protocol,
            local_addr: spec.local_addr.clone(),
            requested_port: spec.requested_port,
        }));
    }

    fn report_one(&self, spec: &ForwardSpec) -> (ForwardReport, Option<String>) {
        let mut r = ForwardReport {
            forward_id: spec.forward_id.clone(),
            state: ForwardState::Connecting,
            public_port: None,
            error: None,
            active: 0,
            total: 0,
            bytes_in: 0,
            bytes_out: 0,
            dropped: 0,
        };
        let Some(group) = self.group(spec) else {
            r.state = ForwardState::Waiting;
            r.error = Some(format!("hosting server '{}' is offline", spec.server_name));
            return (r, None);
        };
        let st = group.state.lock().unwrap();
        let conn_error = match &st.conn {
            ConnStatus::Retrying(e) => Some(e.clone()),
            _ => None,
        };
        let Some(t) = st.tunnels.iter().find(|t| t.key.as_deref() == Some(&spec.forward_id)) else {
            r.error = conn_error;
            return (r, None);
        };
        r.public_port = t.assigned_port;
        r.active = t.stats.active.load(Ordering::Relaxed);
        r.total = t.stats.total.load(Ordering::Relaxed);
        r.bytes_in = t.stats.bytes_in.load(Ordering::Relaxed);
        r.bytes_out = t.stats.bytes_out.load(Ordering::Relaxed);
        r.dropped = t.stats.dropped.load(Ordering::Relaxed);
        // The latest local-connection problem for this forward, unless one has worked since.
        let last_error = local_problem(&st.log, &t.name, t.protocol);
        match &t.status {
            TunnelStatus::Online => {
                r.state = ForwardState::Online;
                r.error = last_error;
            }
            TunnelStatus::Failed(reason) => {
                r.state = ForwardState::Failed;
                r.error = Some(reason.clone());
            }
            TunnelStatus::Offline | TunnelStatus::Requesting => r.error = conn_error,
        }
        let public = spec.public_host.as_ref().zip(t.assigned_port).map(|(h, p)| format!("{h}:{p}"));
        (r, public)
    }

    pub fn reports(&self) -> Vec<ForwardReport> {
        self.specs.iter().map(|s| self.report_one(s).0).collect()
    }

    /// Round-trip time to each hosting server this device is using, from QUIC's own
    /// estimate. Also sends an empty datagram (ignored by the server, but acknowledged)
    /// so the estimate has a fresh sample by the next measurement.
    pub fn latency(&self) -> Vec<PathLatency> {
        self.groups
            .iter()
            .map(|(key, g)| {
                let forward_ids = self.specs.iter().filter(|s| group_key(s).as_ref() == Some(key)).map(|s| s.forward_id.clone()).collect();
                let conn = g.state.lock().unwrap().quic.clone();
                let path = conn.map(|c| {
                    let _ = c.send_datagram(bytes::Bytes::new());
                    c.stats().path
                });
                PathLatency { forward_ids, rtt_us: path.map(|p| p.rtt.as_micros() as u64), min_rtt_us: path.map(|p| p.min_rtt.as_micros() as u64) }
            })
            .collect()
    }

    /// Everything the Troubleshoot tool needs except the local checks, which are slow
    /// and run afterwards without holding the lock (see [`DiagnosisJob::run`]).
    pub fn diagnosis(&self) -> DiagnosisJob {
        let forwards = self
            .specs
            .iter()
            .map(|s| {
                let (arrived, last_error) = self.group(s).map_or((0, None), |g| {
                    let st = g.state.lock().unwrap();
                    let t = st.tunnels.iter().find(|t| t.key.as_deref() == Some(&s.forward_id));
                    let arrived = t.map_or(0, |t| t.stats.arrived.load(Ordering::Relaxed));
                    let err = t.and_then(|t| local_problem(&st.log, &t.name, t.protocol));
                    (arrived, err)
                });
                ForwardDiagnosis { forward_id: s.forward_id.clone(), protocol: s.protocol, local_addr: s.local_addr.clone(), local: None, arrived, last_error }
            })
            .collect();
        let servers = self
            .groups
            .iter()
            .map(|(key, g)| {
                let forward_ids = self.specs.iter().filter(|s| group_key(s).as_ref() == Some(key)).map(|s| s.forward_id.clone()).collect();
                let st = g.state.lock().unwrap();
                let error = match &st.conn {
                    ConnStatus::Retrying(e) => Some(e.clone()),
                    ConnStatus::Connecting(_) => Some("still connecting".into()),
                    ConnStatus::Disconnected => Some("not connected".into()),
                    ConnStatus::Connected(_) => None,
                };
                let quic = st.quic.clone();
                ServerDiagnosis {
                    forward_ids,
                    address: key.0.clone(),
                    connected: quic.is_some() && error.is_none(),
                    rtt_us: quic.map(|c| c.rtt().as_micros() as u64),
                    error,
                }
            })
            .collect();
        DiagnosisJob { policy: self.policy, report: DiagnosisReport { local_policy: self.policy.describe().into(), forwards, servers } }
    }

    pub fn local_status(&self) -> Vec<LocalForward> {
        self.specs
            .iter()
            .map(|s| {
                let (r, public_address) = self.report_one(s);
                LocalForward {
                    name: s.name.clone(),
                    protocol: s.protocol.to_string(),
                    local_addr: s.local_addr.clone(),
                    server_name: s.server_name.clone(),
                    public_address: public_address.filter(|_| r.state == ForwardState::Online),
                    state: r.state,
                    error: r.error,
                }
            })
            .collect()
    }
}

/// A diagnosis in progress: the snapshot, plus the local checks still to run.
pub struct DiagnosisJob {
    policy: LocalPolicy,
    report: DiagnosisReport,
}

impl DiagnosisJob {
    pub async fn run(mut self, skip_local: bool) -> DiagnosisReport {
        if !skip_local {
            let checks = self.report.forwards.iter().map(|f| backend::check_local(&f.local_addr, f.protocol, self.policy));
            let results = futures_util::future::join_all(checks).await;
            for (f, r) in self.report.forwards.iter_mut().zip(results) {
                f.local = Some(r);
            }
        }
        self.report
    }
}

/// The latest problem reaching a forward's local service, from the tunnel log, unless a
/// connection of the same protocol has worked since (a service that was restarting, or
/// started after the first player tried, isn't a problem any more). TCP and UDP forwards of
/// one relay share a name, so lines are told apart by what they say.
fn local_problem(log: &std::collections::VecDeque<String>, name: &str, protocol: Protocol) -> Option<String> {
    let prefix = format!("'{name}':");
    for line in log.iter().rev() {
        let Some(at) = line.find(&prefix) else { continue };
        let msg = &line[at..];
        let udp_line = msg.contains("UDP flow");
        let ok = match protocol {
            Protocol::Tcp => msg.contains("connection from"),
            Protocol::Udp => msg.contains("new UDP flow"),
        };
        if ok {
            return None;
        }
        let problem = match protocol {
            Protocol::Tcp => !udp_line && (msg.contains("could not reach") || msg.contains("timed out connecting")),
            Protocol::Udp => udp_line && msg.contains("failed"),
        } || (msg.contains("not allowed") && udp_line == (protocol == Protocol::Udp));
        if problem {
            return Some(line.split_once("] ").map_or(line.as_str(), |(_, m)| m).to_string());
        }
    }
    None
}

#[cfg(test)]
mod local_problem_tests {
    use super::*;

    fn log(lines: &[&str]) -> std::collections::VecDeque<String> {
        lines.iter().map(|l| format!("[12:00:00] {l}")).collect()
    }

    #[test]
    fn a_later_connection_clears_an_earlier_problem() {
        let refused = "'Relay': 1.2.3.4:5 could not reach local service 127.0.0.1:25565: refused";
        let worked = "'Relay': connection from 1.2.3.4:6 -> 127.0.0.1:25565";
        assert_eq!(local_problem(&log(&[refused]), "Relay", Protocol::Tcp).as_deref(), Some(refused));
        assert_eq!(local_problem(&log(&[refused, worked]), "Relay", Protocol::Tcp), None);
        assert!(local_problem(&log(&[worked, refused]), "Relay", Protocol::Tcp).is_some());
    }

    #[test]
    fn tcp_and_udp_are_judged_apart() {
        let udp_failed = "'Relay': UDP flow to 127.0.0.1:25565 failed: refused";
        let tcp_worked = "'Relay': connection from 1.2.3.4:6 -> 127.0.0.1:25565";
        let l = log(&[udp_failed, tcp_worked]);
        assert_eq!(local_problem(&l, "Relay", Protocol::Tcp), None);
        assert!(local_problem(&l, "Relay", Protocol::Udp).is_some());
        assert_eq!(local_problem(&log(&[udp_failed]), "Relay", Protocol::Tcp), None);
        assert_eq!(local_problem(&l, "Other", Protocol::Udp), None);
    }
}
