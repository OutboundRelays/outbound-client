//! Read-only release checks. No package is downloaded or executed here.
use semver::Version;
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::watch;

pub const DOWNLOADS: &str = "https://outboundrelays.com/downloads";
const INTERVAL: Duration = Duration::from_secs(6 * 3600);

#[derive(Deserialize)]
struct Release {
    platform: String,
    arch: String,
    version: String,
    #[serde(default)]
    version_confirmed: bool,
    url: String,
    size: u64,
}

fn package(os: &str, arch: &str, desktop: bool) -> Option<(&'static str, &'static str, &'static str)> {
    let arch = match arch {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return None,
    };
    match os {
        "windows" => Some(("windows", arch, "exe")),
        "macos" => Some(("macos", "universal", "zip")),
        "linux" if desktop => Some(("linux", arch, "deb")),
        "linux" => Some(("terminal", arch, "deb")),
        _ => None,
    }
}

fn latest(releases: Vec<Release>, (platform, arch, suffix): (&str, &str, &str)) -> Option<Version> {
    let path = format!("/downloads/outbound-app-{platform}-{arch}.{suffix}");
    releases
        .into_iter()
        .filter(|r| r.version_confirmed && r.size > 0 && r.platform == platform && r.arch == arch && r.url == path)
        .filter_map(|r| Version::parse(&r.version).ok())
        .filter(|v| v.pre.is_empty())
        .max_by(Version::cmp_precedence)
}

pub fn newer(version: &Version, installed: &str) -> bool {
    Version::parse(installed).is_ok_and(|v| version.cmp_precedence(&v).is_gt())
}

async fn catalog(client: &reqwest::Client, url: &str) -> anyhow::Result<Vec<Release>> {
    let mut response = client.get(url).header("Cache-Control", "no-cache").send().await?.error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(bytes.len() + chunk.len() <= 256 * 1024, "release metadata too large");
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// The receiver owns the lifetime of the task. A failed check never affects the
/// agent connection or the last successful result.
pub fn monitor(rt: &tokio::runtime::Handle, manager: &str, desktop: bool) -> watch::Receiver<Option<Version>> {
    let (tx, rx) = watch::channel(None);
    let Some(target) = package(std::env::consts::OS, std::env::consts::ARCH, desktop) else {
        return rx;
    };
    let url = format!("{}/api/public/apps", manager.trim_end_matches('/'));
    rt.spawn(async move {
        crate::install_crypto_provider();
        let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        else {
            return;
        };
        loop {
            if let Ok(items) = catalog(&client, &url).await {
                let next = latest(items, target);
                if let Some(v) = next.as_ref().filter(|v| newer(v, env!("CARGO_PKG_VERSION"))) {
                    if tx.borrow().as_ref() != Some(v) {
                        tracing::warn!("Outbound {v} is available. Ready to update? Visit {DOWNLOADS} when you can interrupt your relays.");
                    }
                }
                if tx.send(next).is_err() {
                    return;
                }
            }
            tokio::select! {
                _ = tx.closed() => return,
                _ = tokio::time::sleep(INTERVAL) => {}
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn startup_fetches_only_metadata() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Some((platform, arch, suffix)) = package(std::env::consts::OS, std::env::consts::ARCH, true) else {
            return;
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rx = monitor(
            &tokio::runtime::Handle::current(),
            &format!("http://{}", listener.local_addr().unwrap()),
            true,
        );
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut buffer = [0; 4096];
        let n = socket.read(&mut buffer).await.unwrap();
        let request = String::from_utf8_lossy(&buffer[..n]);
        assert!(request.starts_with("GET /api/public/apps HTTP/1.1"));
        assert!(!request.to_lowercase().contains("authorization:"));
        let body = serde_json::json!([{"platform":platform, "arch":arch, "size":1,"version":"9.1.0","version_confirmed":true,
            "url":format!("/downloads/outbound-app-{platform}-{arch}.{suffix}")}])
        .to_string();
        socket
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.changed()).await.unwrap().unwrap();
        assert_eq!(rx.borrow().as_ref().unwrap().to_string(), "9.1.0");
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());
    }

    #[test]
    fn only_newer_stable_matching_packages_prompt() {
        let items = serde_json::from_str(r#"[
            {"platform":"windows","arch":"x64","version":"0.10.0","version_confirmed":true,"url":"/downloads/outbound-app-windows-x64.exe","size":3},
            {"platform":"windows","arch":"x64","version":"1.0.0-rc.1","version_confirmed":true,"url":"/downloads/outbound-app-windows-x64.exe","size":3},
            {"platform":"windows","arch":"x64","version":"2.0.0","url":"/downloads/outbound-app-windows-x64.exe","size":3},
            {"platform":"windows","arch":"x64","version":"4.0.0","version_confirmed":true,"url":"https://example.com/install","size":3},
            {"platform":"windows","arch":"arm64","version":"5.0.0","version_confirmed":true,"url":"/downloads/outbound-app-windows-arm64.exe","size":3}
        ]"#).unwrap();
        let v = latest(items, package("windows", "x86_64", true).unwrap()).unwrap();
        assert_eq!(v.to_string(), "0.10.0");
        assert!(newer(&v, "0.9.2"));
        assert!(!newer(&v, "0.10.0+local"));
        assert!(!newer(&v, "1.0.0"));
        assert!(!newer(&v, "unknown"));
        assert_eq!(package("macos", "aarch64", true), Some(("macos", "universal", "zip")));
        assert_eq!(package("linux", "x86_64", true), Some(("linux", "x64", "deb")));
        assert_eq!(package("linux", "aarch64", false), Some(("terminal", "arm64", "deb")));
    }
}
