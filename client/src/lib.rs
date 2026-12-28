//! OUTBOUND client library.
//!
//! * [`backend`] – tunnels to one hosting server (QUIC), with reconnects.
//! * [`agent`]   – the background service: manager session, forwards from the dashboard,
//!   OS service install/run.
//! * [`link`]    – "sign in with browser" device linking, used by the desktop app.

pub mod agent;
pub mod backend;
pub mod link;
pub mod updates;

/// rustls needs a process-wide crypto provider for the manager's HTTPS/WSS connections.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
