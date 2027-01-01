//! "Sign in with browser": the desktop app's side of device linking.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use outbound_protocol::device::{LinkPollRequest, LinkPollResponse, LinkStartRequest, LinkStartResponse};

pub const MANAGER_URL: &str = match option_env!("OUTBOUND_DEFAULT_URL") {
    Some(url) => url,
    None => "https://app.outboundrelays.com",
};

pub struct PendingLink {
    pub start: LinkStartResponse,
    /// Page to open in the browser.
    pub browser_url: String,
}

pub(crate) fn http() -> reqwest::Client {
    crate::install_crypto_provider();
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(15)).build().expect("http client")
}

/// Use one canonical address for linking, agent authentication and unlinking.
pub(crate) fn base(manager_url: &str) -> Result<String> {
    let url = reqwest::Url::parse(manager_url.trim()).context("invalid manager address")?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("manager address must not contain credentials, a query or a fragment");
    }
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if url.scheme() != "https" && !(local && url.scheme() == "http") {
        bail!("use HTTPS for remote OUTBOUND managers");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

async fn post<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(url: String, body: &Req) -> Result<Resp> {
    let resp = http().post(&url).header("X-Requested-With", "outbound").json(body).send().await.with_context(|| format!("could not reach {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let msg = resp.json::<serde_json::Value>().await.ok().and_then(|v| v["error"].as_str().map(String::from));
        bail!("{}", msg.unwrap_or_else(|| format!("server returned {status}")));
    }
    Ok(resp.json().await?)
}

pub async fn start(manager_url: &str, device_name: &str) -> Result<PendingLink> {
    let base = base(manager_url)?;
    let start: LinkStartResponse = post(
        format!("{base}/api/device/link/start"),
        &LinkStartRequest { device_name: device_name.to_string(), platform: crate::agent::platform(), hostname: device_name.to_string() },
    )
    .await?;
    let browser_url = format!("{base}/#/link/{}", start.link_id);
    Ok(PendingLink { start, browser_url })
}

pub async fn poll(manager_url: &str, link: &LinkStartResponse) -> Result<LinkPollResponse> {
    let base = base(manager_url)?;
    post(format!("{base}/api/device/link/poll"), &LinkPollRequest { link_id: link.link_id.clone(), poll_secret: link.poll_secret.clone() }).await
}

/// The approval URL and comparison code are public. Keep the poll secret and token in memory.
pub async fn terminal_login(manager_url: &str, name: &str) -> Result<crate::agent::AgentConfig> {
    let manager_url = base(manager_url)?;
    let pending = start(&manager_url, name).await?;
    println!("Open this address on any device:\n{}\nApprove only if the code matches: {}",
        pending.browser_url, pending.start.user_code);
    let wait = async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            match poll(&manager_url, &pending.start).await {
                Ok(LinkPollResponse::Pending) => continue,
                Err(e) => {
                    eprintln!("Waiting for the manager: {e}");
                    continue;
                }
                Ok(LinkPollResponse::Approved { device_id, device_token, .. }) => {
                    return Ok(crate::agent::AgentConfig {
                        manager_url, device_id, device_token, allow_lan: false,
                    });
                }
                Ok(LinkPollResponse::Denied) => bail!("Sign-in was declined."),
                Ok(LinkPollResponse::Expired) => bail!("Sign-in expired. Run login again."),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(pending.start.expires_in_secs.min(900)), wait)
        .await.context("Sign-in timed out. Run login again.")?
}

/// This computer's name, used as the default device name.
pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "My computer".into())
}
