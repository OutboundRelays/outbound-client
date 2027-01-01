//! Networking side of the client. Runs on a Tokio runtime; the UI talks to it by
//! sending [`Command`]s and reading the shared [`State`].

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use outbound_protocol::{self as proto, ClientMsg, Protocol, ServerMsg, TcpStreamHeader};
use quinn::{RecvStream, SendStream};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const RETRY_DELAY: Duration = Duration::from_secs(3);
const TUNNEL_RETRY: Duration = Duration::from_secs(5);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_FLOW_IDLE: Duration = Duration::from_secs(60);
const MAX_UDP_FLOWS: usize = 4096;
const MAX_LOG_LINES: usize = 500;

// ---------------------------------------------------------------- local policy

/// Which local destinations forwards may reach. Checked on the *resolved* address at
/// connect time, so a hostname can't be re-pointed (DNS rebinding) past the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalPolicy {
    /// Only services on this computer (127.0.0.0/8, ::1).
    LoopbackOnly,
    /// This computer plus private LAN ranges (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
    AllowLan,
}

impl LocalPolicy {
    pub fn allows(self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if ip.is_loopback() {
            return true;
        }
        if self == LocalPolicy::LoopbackOnly {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT / tailnets
            }
            IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // unique local
        }
        // Link-local (incl. 169.254.169.254 cloud metadata), multicast, broadcast and
        // public internet addresses are never allowed: the agent must not become a proxy.
    }

    pub fn describe(self) -> &'static str {
        match self {
            LocalPolicy::LoopbackOnly => "only services on this computer",
            LocalPolicy::AllowLan => "this computer and the local network",
        }
    }
}

/// Resolve `local` and keep only addresses the policy allows.
pub async fn resolve_local(local: &str, policy: LocalPolicy) -> Result<Vec<SocketAddr>> {
    let all: Vec<SocketAddr> = tokio::net::lookup_host(local).await.with_context(|| format!("cannot resolve {local}"))?.collect();
    let allowed: Vec<SocketAddr> = all.iter().copied().filter(|a| policy.allows(a.ip())).collect();
    if allowed.is_empty() {
        let shown = all.first().map(|a| a.ip().to_string()).unwrap_or_else(|| local.to_string());
        bail!("{local} ({shown}) is not allowed: this device permits {}", policy.describe());
    }
    Ok(allowed)
}

/// Try a forward's local service directly (the Troubleshoot tool). TCP: connect and
/// close straight away. UDP: send one empty datagram; a refusal (ICMP port unreachable)
/// means nothing is listening, silence is inconclusive.
pub async fn check_local(local: &str, protocol: Protocol, policy: LocalPolicy) -> outbound_protocol::device::LocalCheck {
    use outbound_protocol::device::LocalCheck;
    let check = |outcome: &str, detail: Option<String>, ms: Option<f64>| LocalCheck { outcome: outcome.into(), detail, ms };
    let addrs = match resolve_local(local, policy).await {
        Ok(a) => a,
        Err(e) => {
            let text = format!("{e:#}");
            let outcome = if text.contains("not allowed") { "not_allowed" } else { "unresolved" };
            return check(outcome, Some(text), None);
        }
    };
    let started = Instant::now();
    let ms = |s: Instant| Some((s.elapsed().as_secs_f64() * 10_000.0).round() / 10.0);
    let refused = |e: &std::io::Error| matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset);
    match protocol {
        Protocol::Tcp => match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addrs[..])).await {
            Ok(Ok(_stream)) => check("reachable", None, ms(started)),
            Ok(Err(e)) if refused(&e) => check("refused", Some(e.to_string()), None),
            Ok(Err(e)) => check("error", Some(e.to_string()), None),
            Err(_) => check("timeout", None, None),
        },
        Protocol::Udp => {
            let addr = addrs[0];
            let probe = async {
                let socket = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
                socket.connect(addr).await?;
                socket.send(&[]).await?;
                let mut buf = [0u8; 2048];
                match tokio::time::timeout(Duration::from_millis(1500), socket.recv(&mut buf)).await {
                    Ok(r) => r.map(Some),
                    Err(_) => Ok(None),
                }
            };
            match probe.await {
                Ok(Some(_)) => check("reachable", None, ms(started)),
                Ok(None) => check("no_reply", None, None),
                Err(e) if refused(&e) => check("refused", Some(e.to_string()), None),
                Err(e) => check("error", Some(e.to_string()), None),
            }
        }
    }
}

// ---------------------------------------------------------------- shared state

#[derive(Default, Debug)]
pub struct TunnelStats {
    /// Open TCP connections / live UDP flows.
    pub active: AtomicU64,
    pub total: AtomicU64,
    /// Bytes delivered to the local service.
    pub bytes_in: AtomicU64,
    /// Bytes sent back from the local service.
    pub bytes_out: AtomicU64,
    /// UDP packets dropped (too large for a QUIC datagram, or send failures).
    pub dropped: AtomicU64,
    /// Connections / new flows that arrived from the server, before trying the local
    /// service (so the Troubleshoot tool can tell "never arrived" from "service refused").
    pub arrived: AtomicU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelStatus {
    Offline,
    Requesting,
    Online,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct NewTunnel {
    /// Caller's stable identifier (e.g. the dashboard forward id), for `RemoveKey`.
    pub key: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    /// Local service, e.g. `127.0.0.1:25565`.
    pub local_addr: String,
    /// Desired public port; 0 = let the server choose.
    pub requested_port: u16,
}

#[derive(Debug, Clone)]
pub struct TunnelEntry {
    pub id: u32,
    pub key: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub local_addr: String,
    pub requested_port: u16,
    /// Port the server gave us last time; re-requested on reconnect so the address stays stable.
    pub assigned_port: Option<u16>,
    pub public_addr: Option<String>,
    pub status: TunnelStatus,
    pub stats: Arc<TunnelStats>,
    /// After the server refuses to open it: when to ask again.
    pub retry_at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnStatus {
    Disconnected,
    Connecting(String),
    Connected(String),
    Retrying(String),
}

pub struct State {
    pub conn: ConnStatus,
    pub policy: LocalPolicy,
    /// Device token presented to the hosting server (required by managed servers).
    pub auth_token: Option<String>,
    /// Expected SHA-256 (hex) of the hosting server certificate. `None` = accept any
    /// (development only).
    pub cert_pin: Option<String>,
    pub tunnels: Vec<TunnelEntry>,
    pub log: VecDeque<String>,
    /// The live QUIC connection to the hosting server, while connected (for latency).
    pub quic: Option<quinn::Connection>,
    next_id: u32,
    started: Instant,
}

pub type SharedState = Arc<Mutex<State>>;

impl State {
    /// Loopback-only policy.
    pub fn new_shared() -> SharedState {
        Self::new_shared_with_policy(LocalPolicy::LoopbackOnly)
    }

    pub fn new_shared_with_policy(policy: LocalPolicy) -> SharedState {
        Self::new_shared_full(policy, None, None)
    }

    pub fn new_shared_full(policy: LocalPolicy, auth_token: Option<String>, cert_pin: Option<String>) -> SharedState {
        Arc::new(Mutex::new(State {
            conn: ConnStatus::Disconnected,
            policy,
            auth_token,
            cert_pin,
            tunnels: Vec::new(),
            log: VecDeque::new(),
            quic: None,
            next_id: 1,
            started: Instant::now(),
        }))
    }

    pub fn log(&mut self, msg: impl Into<String>) {
        let t = self.started.elapsed().as_secs_f32();
        self.log.push_back(format!("[{t:>8.1}s] {}", msg.into()));
        while self.log.len() > MAX_LOG_LINES {
            self.log.pop_front();
        }
    }

    fn add_tunnel(&mut self, t: NewTunnel, status: TunnelStatus) -> TunnelEntry {
        let id = self.next_id;
        self.next_id += 1;
        let entry = TunnelEntry {
            id,
            key: t.key,
            name: t.name,
            protocol: t.protocol,
            local_addr: t.local_addr,
            requested_port: t.requested_port,
            assigned_port: None,
            public_addr: None,
            status,
            stats: Arc::new(TunnelStats::default()),
            retry_at: None,
        };
        self.tunnels.push(entry.clone());
        entry
    }

    fn tunnel_mut(&mut self, id: u32) -> Option<&mut TunnelEntry> {
        self.tunnels.iter_mut().find(|t| t.id == id)
    }
}

fn log(state: &SharedState, msg: impl Into<String>) {
    state.lock().unwrap().log(msg);
}

fn set_conn(state: &SharedState, status: ConnStatus) {
    state.lock().unwrap().conn = status;
}

// ---------------------------------------------------------------- commands

#[derive(Debug, Clone)]
pub enum Command {
    /// Connect to `host:port` (port defaults to 4433). Reconnects automatically until `Disconnect`.
    Connect(String),
    Disconnect,
    AddTunnel(NewTunnel),
    RemoveTunnel(u32),
    /// Remove every tunnel added with this key.
    RemoveKey(String),
}

/// Start the backend on its own thread with its own runtime (used by the GUI).
pub fn spawn(state: SharedState) -> mpsc::UnboundedSender<Command> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::Builder::new()
        .name("outbound-net".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("failed to build tokio runtime");
            rt.block_on(run(state, rx));
        })
        .expect("failed to spawn network thread");
    tx
}

/// Handle commands while not connected.
fn apply_offline(state: &SharedState, cmd: Command) {
    let mut st = state.lock().unwrap();
    match cmd {
        Command::AddTunnel(t) => {
            let e = st.add_tunnel(t, TunnelStatus::Offline);
            st.log(format!("added forward '{}' ({} -> {}); will open when connected", e.name, e.protocol, e.local_addr));
        }
        Command::RemoveTunnel(id) => st.tunnels.retain(|t| t.id != id),
        Command::RemoveKey(key) => st.tunnels.retain(|t| t.key.as_deref() != Some(&key)),
        Command::Connect(_) | Command::Disconnect => {}
    }
}

fn mark_all_offline(state: &SharedState) {
    let mut st = state.lock().unwrap();
    for t in &mut st.tunnels {
        t.status = TunnelStatus::Offline;
    }
}

enum Outcome {
    UserDisconnect,
    Shutdown,
    Lost(String),
}

/// Main backend loop. Ends when the command channel closes.
pub async fn run(state: SharedState, mut rx: mpsc::UnboundedReceiver<Command>) {
    let mut target: Option<String> = None;
    loop {
        let Some(server) = target.clone() else {
            match rx.recv().await {
                None => return,
                Some(Command::Connect(s)) => target = Some(s),
                Some(cmd) => apply_offline(&state, cmd),
            }
            continue;
        };

        set_conn(&state, ConnStatus::Connecting(server.clone()));
        let outcome = session(&state, &server, &mut rx).await;
        state.lock().unwrap().quic = None;
        mark_all_offline(&state);

        match outcome {
            Outcome::Shutdown => return,
            Outcome::UserDisconnect => {
                target = None;
                set_conn(&state, ConnStatus::Disconnected);
                log(&state, "disconnected");
            }
            Outcome::Lost(err) => {
                log(&state, format!("{err}; retrying in {}s", RETRY_DELAY.as_secs()));
                set_conn(&state, ConnStatus::Retrying(err));
                let delay = tokio::time::sleep(RETRY_DELAY);
                tokio::pin!(delay);
                loop {
                    tokio::select! {
                        _ = &mut delay => break,
                        cmd = rx.recv() => match cmd {
                            None => return,
                            Some(Command::Disconnect) => {
                                target = None;
                                set_conn(&state, ConnStatus::Disconnected);
                                log(&state, "disconnected");
                                break;
                            }
                            Some(Command::Connect(s)) => { target = Some(s); break; }
                            Some(cmd) => apply_offline(&state, cmd),
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- session

struct Target {
    protocol: Protocol,
    name: String,
    local_addr: String,
    stats: Arc<TunnelStats>,
}

type Targets = Arc<RwLock<HashMap<u32, Target>>>;

fn target_of(e: &TunnelEntry) -> Target {
    Target { protocol: e.protocol, name: e.name.clone(), local_addr: e.local_addr.clone(), stats: e.stats.clone() }
}

struct Established {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    send: SendStream,
    recv: RecvStream,
    /// Host to show in public addresses.
    public_host: String,
}

async fn session(state: &SharedState, server: &str, rx: &mut mpsc::UnboundedReceiver<Command>) -> Outcome {
    // Connect, while still letting the user cancel or edit forwards.
    let (token, pin) = {
        let st = state.lock().unwrap();
        (st.auth_token.clone(), st.cert_pin.clone())
    };
    let connecting = connect(server, token, pin);
    tokio::pin!(connecting);
    let est = loop {
        tokio::select! {
            r = &mut connecting => match r {
                Ok(est) => break est,
                Err(e) => return Outcome::Lost(format!("could not connect to {server}: {e:#}")),
            },
            cmd = rx.recv() => match cmd {
                None => return Outcome::Shutdown,
                Some(Command::Disconnect) => return Outcome::UserDisconnect,
                Some(Command::Connect(_)) => {}
                Some(cmd) => apply_offline(state, cmd),
            }
        }
    };
    let Established { endpoint, conn, mut send, recv, public_host } = est;
    state.lock().unwrap().quic = Some(conn.clone());
    set_conn(state, ConnStatus::Connected(server.to_string()));
    log(state, format!("connected to {server} (public host: {public_host})"));

    let targets: Targets = Arc::new(RwLock::new(HashMap::new()));
    let (msg_tx, mut msg_rx) = mpsc::channel::<ServerMsg>(64);
    let mut tasks = JoinSet::new(); // aborted when this function returns
    tasks.spawn(read_server_msgs(recv, msg_tx));
    tasks.spawn(accept_tcp_streams(conn.clone(), targets.clone(), state.clone()));
    tasks.spawn(udp_datagrams(conn.clone(), targets.clone(), state.clone()));

    // (Re)open every configured forward.
    let requests: Vec<ClientMsg> = {
        let mut st = state.lock().unwrap();
        let mut tg = targets.write().unwrap();
        st.tunnels
            .iter_mut()
            .map(|t| {
                t.status = TunnelStatus::Requesting;
                t.retry_at = None;
                tg.insert(t.id, target_of(t));
                ClientMsg::OpenTunnel { tunnel_id: t.id, protocol: t.protocol, requested_port: t.assigned_port.unwrap_or(t.requested_port) }
            })
            .collect()
    };
    for m in &requests {
        if let Err(e) = proto::write_msg(&mut send, m).await {
            return Outcome::Lost(format!("control stream error: {e:#}"));
        }
    }

    let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = retry_tick.tick() => {
                // Ask again for forwards the server refused (e.g. port busy, or not yet authorized).
                let due: Vec<ClientMsg> = {
                    let mut st = state.lock().unwrap();
                    let now = Instant::now();
                    st.tunnels
                        .iter_mut()
                        .filter(|t| t.retry_at.is_some_and(|at| at <= now))
                        .map(|t| {
                            t.retry_at = None;
                            t.status = TunnelStatus::Requesting;
                            ClientMsg::OpenTunnel { tunnel_id: t.id, protocol: t.protocol, requested_port: t.assigned_port.unwrap_or(t.requested_port) }
                        })
                        .collect()
                };
                for m in &due {
                    if let Err(e) = proto::write_msg(&mut send, m).await {
                        return Outcome::Lost(format!("control stream error: {e:#}"));
                    }
                }
            }
            cmd = rx.recv() => {
                let msg = match cmd {
                    None => {
                        conn.close(0u32.into(), b"shutdown");
                        return Outcome::Shutdown;
                    }
                    Some(Command::Disconnect) => {
                        conn.close(0u32.into(), b"disconnect");
                        let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
                        return Outcome::UserDisconnect;
                    }
                    Some(Command::Connect(_)) => continue,
                    Some(Command::AddTunnel(t)) => {
                        let e = state.lock().unwrap().add_tunnel(t, TunnelStatus::Requesting);
                        targets.write().unwrap().insert(e.id, target_of(&e));
                        ClientMsg::OpenTunnel { tunnel_id: e.id, protocol: e.protocol, requested_port: e.requested_port }
                    }
                    Some(Command::RemoveTunnel(id)) => {
                        state.lock().unwrap().tunnels.retain(|t| t.id != id);
                        targets.write().unwrap().remove(&id);
                        ClientMsg::CloseTunnel { tunnel_id: id }
                    }
                    Some(Command::RemoveKey(key)) => {
                        let ids: Vec<u32> = {
                            let mut st = state.lock().unwrap();
                            let ids = st.tunnels.iter().filter(|t| t.key.as_deref() == Some(&key)).map(|t| t.id).collect();
                            st.tunnels.retain(|t| t.key.as_deref() != Some(&key));
                            ids
                        };
                        let mut failed = None;
                        for id in ids {
                            targets.write().unwrap().remove(&id);
                            if let Err(e) = proto::write_msg(&mut send, &ClientMsg::CloseTunnel { tunnel_id: id }).await {
                                failed = Some(e);
                            }
                        }
                        if let Some(e) = failed {
                            return Outcome::Lost(format!("control stream error: {e:#}"));
                        }
                        continue;
                    }
                };
                if let Err(e) = proto::write_msg(&mut send, &msg).await {
                    return Outcome::Lost(format!("control stream error: {e:#}"));
                }
            }
            msg = msg_rx.recv() => {
                let Some(msg) = msg else {
                    return Outcome::Lost("server closed the control stream".into());
                };
                let mut st = state.lock().unwrap();
                match msg {
                    ServerMsg::TunnelOpened { tunnel_id, public_port } => {
                        if let Some(t) = st.tunnel_mut(tunnel_id) {
                            let addr = format!("{public_host}:{public_port}");
                            t.assigned_port = Some(public_port);
                            t.retry_at = None;
                            t.public_addr = Some(addr.clone());
                            t.status = TunnelStatus::Online;
                            let line = format!("'{}' online: {} {addr} -> {}", t.name, t.protocol, t.local_addr);
                            st.log(line);
                        }
                    }
                    ServerMsg::TunnelFailed { tunnel_id, reason } => {
                        if let Some(t) = st.tunnel_mut(tunnel_id) {
                            t.status = TunnelStatus::Failed(reason.clone());
                            t.retry_at = Some(Instant::now() + TUNNEL_RETRY);
                            let line = format!("'{}' failed: {reason}", t.name);
                            st.log(line);
                        }
                    }
                    ServerMsg::TunnelClosed { tunnel_id, reason } => {
                        targets.write().unwrap().remove(&tunnel_id);
                        if let Some(t) = st.tunnel_mut(tunnel_id) {
                            t.status = TunnelStatus::Failed(format!("closed by server: {reason}"));
                            t.public_addr = None;
                            let line = format!("'{}' closed by server: {reason}", t.name);
                            st.log(line);
                        }
                    }
                    other => st.log(format!("unexpected server message: {other:?}")),
                }
            }
            reason = conn.closed() => {
                return Outcome::Lost(format!("connection lost ({reason})"));
            }
        }
    }
}

async fn connect(server: &str, token: Option<String>, pin: Option<String>) -> Result<Established> {
    let config = client_config(pin, token.is_some())?;
    let (host, addr) = resolve(server).await?;
    let bind: SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse()?;
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);

    let conn = endpoint.connect(addr, proto::SERVER_NAME)?.await.context("QUIC handshake failed")?;
    let (mut send, mut recv) = conn.open_bi().await?;
    proto::write_msg(&mut send, &ClientMsg::Hello { version: proto::PROTOCOL_VERSION, client_name: "outbound-client".into(), token }).await?;
    let public_host = match proto::read_msg::<_, ServerMsg>(&mut recv).await?.context("server closed before welcome")? {
        ServerMsg::Welcome { public_host, .. } => public_host.unwrap_or(host),
        ServerMsg::Rejected { reason } => bail!("server rejected client: {reason}"),
        other => bail!("unexpected handshake reply: {other:?}"),
    };
    Ok(Established { endpoint, conn, send, recv, public_host })
}

/// Accepts `host`, `host:port`, `1.2.3.4:port`, `[::1]:port`. Returns (display host, address).
async fn resolve(server: &str) -> Result<(String, SocketAddr)> {
    let server = server.trim();
    if server.is_empty() {
        bail!("no server address given");
    }
    let has_port = server.rsplit_once(':').is_some_and(|(h, p)| p.parse::<u16>().is_ok() && (!h.contains(':') || h.starts_with('[')));
    let with_port = if has_port { server.to_string() } else { format!("{server}:{}", proto::DEFAULT_SERVER_PORT) };
    let host = with_port.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_default();
    let addr = tokio::net::lookup_host(&with_port)
        .await
        .with_context(|| format!("cannot resolve {with_port}"))?
        .next()
        .with_context(|| format!("no addresses for {with_port}"))?;
    Ok((host, addr))
}

fn client_config(pin: Option<String>, authenticated: bool) -> Result<quinn::ClientConfig> {
    if authenticated && !pin.as_ref().is_some_and(|p| p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        bail!("managed hosting server requires a valid certificate fingerprint");
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = match pin {
        Some(pin) => Arc::new(PinnedCert { sha256: pin.to_ascii_lowercase(), provider: provider.clone() }),
        None => Arc::new(InsecureAcceptAnyCert(provider.clone())),
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![proto::ALPN.to_vec()];

    let mut cfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
        .max_concurrent_bidi_streams(16u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
        .datagram_send_buffer_size(4 * 1024 * 1024);
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Accepts exactly one server certificate, identified by its SHA-256 (sent by the
/// manager). The TLS handshake signature is still verified against that certificate.
#[derive(Debug)]
struct PinnedCert {
    sha256: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

pub fn cert_sha256(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect()
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if cert_sha256(end_entity) == self.sha256 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("hosting server certificate does not match the fingerprint OUTBOUND expects".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// DEVELOPMENT ONLY: accepts any server certificate. Used when no fingerprint is known
/// (e.g. connecting straight to a standalone test server).
#[derive(Debug)]
struct InsecureAcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for InsecureAcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn read_server_msgs(mut recv: RecvStream, tx: mpsc::Sender<ServerMsg>) {
    while let Ok(Some(msg)) = proto::read_msg::<_, ServerMsg>(&mut recv).await {
        if tx.send(msg).await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------- TCP

/// Decrements `active` when a connection/flow ends, however it ends.
struct ActiveGuard(Arc<TunnelStats>);

impl ActiveGuard {
    fn new(stats: Arc<TunnelStats>) -> Self {
        stats.active.fetch_add(1, Ordering::Relaxed);
        stats.total.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn accept_tcp_streams(conn: quinn::Connection, targets: Targets, state: SharedState) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        let targets = targets.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_tcp_stream(send, recv, &targets, &state).await {
                log(&state, format!("TCP: {e:#}"));
            }
        });
    }
}

async fn handle_tcp_stream(mut send: SendStream, mut recv: RecvStream, targets: &Targets, state: &SharedState) -> Result<()> {
    let header: TcpStreamHeader = tokio::time::timeout(Duration::from_secs(10), proto::read_msg(&mut recv))
        .await
        .context("timed out waiting for stream header")??
        .context("stream closed before header")?;

    let target =
        targets.read().unwrap().get(&header.tunnel_id).filter(|t| t.protocol == Protocol::Tcp).map(|t| (t.name.clone(), t.local_addr.clone(), t.stats.clone()));
    let Some((name, local, stats)) = target else {
        let _ = send.reset(1u32.into());
        bail!("connection for unknown tunnel {}", header.tunnel_id);
    };
    stats.arrived.fetch_add(1, Ordering::Relaxed);

    let policy = state.lock().unwrap().policy;
    let addrs = match resolve_local(&local, policy).await {
        Ok(a) => a,
        Err(e) => {
            let _ = send.reset(3u32.into());
            bail!("'{name}': {e:#}");
        }
    };
    let local_stream = match tokio::time::timeout(LOCAL_CONNECT_TIMEOUT, TcpStream::connect(&addrs[..])).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = send.reset(2u32.into());
            bail!("'{name}': {} could not reach local service {local}: {e}", header.peer);
        }
        Err(_) => {
            let _ = send.reset(2u32.into());
            bail!("'{name}': {} timed out connecting to local service {local}", header.peer);
        }
    };
    let _ = local_stream.set_nodelay(true);
    log(state, format!("'{name}': connection from {} -> {local}", header.peer));

    let _active = ActiveGuard::new(stats.clone());
    let (mut rd, mut wr) = local_stream.into_split();
    tokio::try_join!(proto::pump(&mut recv, &mut wr, &stats.bytes_in), proto::pump(&mut rd, &mut send, &stats.bytes_out),)?;
    Ok(())
}

// ---------------------------------------------------------------- UDP

struct ClientFlow {
    socket: Arc<UdpSocket>,
    stats: Arc<TunnelStats>,
    last_seen: Arc<AtomicU64>,
    reader: tokio::task::AbortHandle,
    _active: ActiveGuard,
}

impl Drop for ClientFlow {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn millis_since(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis() as u64
}

/// Server -> local UDP service. One connected local socket per external peer (flow),
/// so replies map back to the right peer.
async fn udp_datagrams(conn: quinn::Connection, targets: Targets, state: SharedState) {
    let epoch = Instant::now();
    let mut flows: HashMap<(u32, u32), ClientFlow> = HashMap::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            dg = conn.read_datagram() => {
                let Ok(dg) = dg else { return };
                let Some((tunnel_id, flow_id, payload)) = proto::decode_datagram(&dg) else { continue };
                let key = (tunnel_id, flow_id);
                if !flows.contains_key(&key) {
                    let target = targets
                        .read()
                        .unwrap()
                        .get(&tunnel_id)
                        .filter(|t| t.protocol == Protocol::Udp)
                        .map(|t| (t.name.clone(), t.local_addr.clone(), t.stats.clone()));
                    let Some((name, local, stats)) = target else { continue };
                    stats.arrived.fetch_add(1, Ordering::Relaxed);
                    if flows.len() >= MAX_UDP_FLOWS { continue }
                    let policy = state.lock().unwrap().policy;
                    match open_flow(&conn, tunnel_id, flow_id, &local, policy, stats, epoch).await {
                        Ok(flow) => {
                            log(&state, format!("'{name}': new UDP flow -> {local}"));
                            flows.insert(key, flow);
                        }
                        Err(e) => {
                            log(&state, format!("'{name}': UDP flow to {local} failed: {e:#}"));
                            continue;
                        }
                    }
                }
                let flow = &flows[&key];
                flow.last_seen.store(millis_since(epoch), Ordering::Relaxed);
                if flow.socket.send(payload).await.is_ok() {
                    flow.stats.bytes_in.fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
            _ = sweep.tick() => {
                let now = millis_since(epoch);
                let idle = UDP_FLOW_IDLE.as_millis() as u64;
                let live = targets.read().unwrap();
                flows.retain(|(tid, _), f| {
                    live.contains_key(tid) && now.saturating_sub(f.last_seen.load(Ordering::Relaxed)) < idle
                });
            }
        }
    }
}

async fn open_flow(
    conn: &quinn::Connection,
    tunnel_id: u32,
    flow_id: u32,
    local: &str,
    policy: LocalPolicy,
    stats: Arc<TunnelStats>,
    epoch: Instant,
) -> Result<ClientFlow> {
    let addr = resolve_local(local, policy).await?[0];
    let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let socket = Arc::new(UdpSocket::bind(bind).await?);
    socket.connect(addr).await?;
    let last_seen = Arc::new(AtomicU64::new(millis_since(epoch)));

    let reader = {
        let (conn, socket, stats, last_seen) = (conn.clone(), socket.clone(), stats.clone(), last_seen.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = match socket.recv(&mut buf).await {
                    Ok(n) => n,
                    // Windows reports ICMP port-unreachable as a recv error; keep the flow alive.
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused) => continue,
                    Err(_) => return,
                };
                last_seen.store(millis_since(epoch), Ordering::Relaxed);
                let max = conn.max_datagram_size().unwrap_or(0);
                if n + proto::DATAGRAM_HEADER_LEN > max {
                    stats.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match conn.send_datagram(proto::encode_datagram(tunnel_id, flow_id, &buf[..n]).into()) {
                    Ok(()) => {
                        stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => {
                        stats.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        })
        .abort_handle()
    };
    Ok(ClientFlow { socket, _active: ActiveGuard::new(stats.clone()), stats, last_seen, reader })
}

#[cfg(test)]
mod tests {
    use super::LocalPolicy;

    #[test]
    fn authenticated_connections_require_a_fingerprint() {
        assert!(super::client_config(None, true).is_err());
        assert!(super::client_config(Some("z".repeat(64)), true).is_err());
        assert!(super::client_config(Some("ab".repeat(32)), true).is_ok());
        assert!(super::client_config(None, false).is_ok());
    }

    #[test]
    fn local_policy() {
        let ip = |s: &str| s.parse().unwrap();
        let lo = LocalPolicy::LoopbackOnly;
        let lan = LocalPolicy::AllowLan;
        assert!(lo.allows(ip("127.0.0.1")) && lo.allows(ip("::1")) && lo.allows(ip("::ffff:127.0.0.1")));
        assert!(!lo.allows(ip("192.168.1.10")));
        assert!(lan.allows(ip("192.168.1.10")) && lan.allows(ip("10.0.0.5")) && lan.allows(ip("172.20.1.1")));
        assert!(lan.allows(ip("100.100.1.1")) && lan.allows(ip("fd00::1")));
        for bad in ["169.254.169.254", "8.8.8.8", "0.0.0.0", "224.0.0.1", "255.255.255.255", "fe80::1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!lan.allows(ip(bad)), "{bad} must be refused");
        }
    }
}
