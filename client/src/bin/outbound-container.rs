//! Container entry point. No root privileges or service manager required.
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use outbound_client::{
    agent::{self, AgentConfig, AgentStatus},
    link,
};
use std::{fs, io::Write, path::Path};

#[derive(Parser)]
#[command(version, about = "Outbound container agent")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Link this volume to an account once, before starting the container.
    Login {
        #[arg(long, default_value = "Outbound Docker")]
        name: String,
        #[arg(long, default_value = link::MANAGER_URL)]
        manager: String,
    },
    /// Run the agent in the foreground.
    Run,
    /// Report the current manager connection.
    Status,
}

fn save(path: &Path, cfg: &AgentConfig) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let mut file = options.open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(cfg)?)?;
        file.sync_all()?;
        // Publish only a complete credential file, without replacing a device.
        fs::hard_link(&tmp, path)?;
        Ok(())
    })();
    drop(file);
    fs::remove_file(tmp)?;
    result
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = Path::new("/data/agent.json");
    let status = Path::new("/tmp/status.json");
    match Cli::parse().command {
        Command::Login { manager, name } => {
            ensure!(
                !config.try_exists()?,
                "Already linked. Use a new volume to link another device."
            );
            let url = reqwest::Url::parse(&manager)?;
            ensure!(
                url.scheme() == "https"
                    || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")),
                "Use HTTPS for remote managers"
            );
            let cfg = link::terminal_login(&manager, &name).await?;
            save(config, &cfg).context("saving the linked device in /data")?;
            println!("Device linked. Start the container with the same volume.");
        }
        Command::Run => {
            tracing_subscriber::fmt().with_ansi(false).init();
            let cfg =
                AgentConfig::load(config).context("Run login with the same /data volume first")?;
            tokio::select! {
                _ = agent::run(cfg, Some(status.into())) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Command::Status => {
            let state = AgentStatus::read(status)
                .filter(AgentStatus::is_fresh)
                .context("No recent status from the agent")?;
            println!("{}", state.manager_state);
            if let Some(version) = state.update_available {
                println!("Client {version} available. Schedule an image update when you can interrupt relays.");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_persists_and_cannot_be_overwritten() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("outbound-device-test-{}.json", std::process::id()));
        let mut cfg = AgentConfig {
            manager_url: link::MANAGER_URL.into(),
            device_id: "first".into(),
            device_token: "sample".into(),
            allow_lan: false,
        };
        save(&path, &cfg)?;
        cfg.device_id = "second".into();
        assert!(save(&path, &cfg).is_err());
        let saved = AgentConfig::load(&path)?;
        fs::remove_file(path)?;
        assert_eq!(saved.device_id, "first");
        assert!(!saved.allow_lan);
        Ok(())
    }
}
