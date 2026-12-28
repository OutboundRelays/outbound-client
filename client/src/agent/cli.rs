//! The agent's command line: the background service, plus install/uninstall helpers the
//! desktop app runs with administrator rights. Used by the standalone `outbound-agent`
//! binary (Linux) and by the desktop app itself when started with one of these
//! commands, so Windows users only need a single `OUTBOUND.exe`.

use std::path::PathBuf;

use crate::agent::{self, service, AgentConfig, AgentStatus};
use anyhow::Result;
use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use service::linux as native;
#[cfg(target_os = "macos")]
use service::macos as native;

#[derive(Parser)]
#[command(version, about = "OUTBOUND background agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Link this computer in a browser and start its agent (sudo on Linux only).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Login {
        #[arg(long, default_value = crate::link::MANAGER_URL)]
        manager: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Restart the agent (sudo on Linux only).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Restart,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    InstallStdin,
    /// Run in the foreground (this is also what the Linux service runs).
    Run {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Where to write the status file the desktop app reads.
        #[arg(long)]
        status: Option<PathBuf>,
    },
    /// Entry point used by the Windows Service Control Manager.
    #[command(hide = true)]
    ServiceRun,
    /// Install and start the agent from a configuration file.
    Install {
        /// Config file to install; deleted afterwards.
        #[arg(long)]
        config: PathBuf,
        /// Write "ok" or the error here (for the desktop app, which can't see our output).
        #[arg(long)]
        result: Option<PathBuf>,
    },
    /// Remove this device from the account and uninstall its agent.
    Uninstall {
        #[arg(long)]
        result: Option<PathBuf>,
    },
    /// Print the running service's status.
    Status,
}

fn init_logging(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    #[cfg(windows)]
    if to_file {
        let path = agent::data_dir().join("agent.log");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 5 * 1024 * 1024) {
            let _ = std::fs::remove_file(&path);
        }
        if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).with_writer(std::sync::Mutex::new(file)).init();
            return;
        }
    }
    let _ = to_file;
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn report(result: Option<PathBuf>, outcome: &Result<()>) {
    if let Some(path) = result {
        let text = match outcome {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("{e:#}"),
        };
        let _ = std::fs::write(path, text);
    }
}

/// The agent commands, as the first command-line argument.
pub const COMMANDS: &[&str] = &["run", "service-run", "install", "uninstall", "status"];

/// Is this process being started as the agent (rather than the desktop window)?
pub fn is_agent_invocation() -> bool {
    std::env::args().nth(1).is_some_and(|a| COMMANDS.contains(&a.as_str()))
}

/// Run the agent command line with this process's arguments.
pub fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Cmd::Login { manager, name } => {
            native::preflight()?;
            if service::is_installed() && !AgentStatus::read(&agent::default_status_path())
                .is_some_and(|s| s.is_fresh() && s.manager_state == "rejected") {
                anyhow::bail!("Already linked. Check outbound status or unlink this device before linking another account.");
            }
            let name = name.unwrap_or_else(crate::link::computer_name);
            let cfg = tokio::runtime::Runtime::new()?.block_on(crate::link::terminal_login(&manager, &name))?;
            native::install(&serde_json::to_vec(&cfg)?)?;
            println!("Linked. Run outbound status to check the connection.");
            Ok(())
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Cmd::Restart => native::restart(),
        #[cfg(target_os = "linux")]
        Cmd::InstallStdin => {
            use std::io::Read;
            let cfg: AgentConfig = serde_json::from_reader(std::io::stdin().lock().take(16384))?;
            service::linux::install(&serde_json::to_vec(&cfg)?)
        }
        Cmd::Run { config, status } => {
            init_logging(false);
            let cfg = AgentConfig::load(&config.unwrap_or_else(agent::default_config_path))?;
            let status = status.unwrap_or_else(agent::default_status_path);
            tokio::runtime::Runtime::new()?.block_on(async {
                tokio::select! {
                    _ = agent::run(cfg, Some(status)) => {}
                    _ = tokio::signal::ctrl_c() => tracing::info!("stopping"),
                }
            });
            Ok(())
        }
        Cmd::ServiceRun => {
            init_logging(true);
            #[cfg(windows)]
            {
                service::windows::run_service()
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("service-run is for Windows; use `run` under systemd")
            }
        }
        Cmd::Install { config, result } => {
            init_logging(false);
            let outcome = service::install(&config);
            report(result, &outcome);
            outcome
        }
        Cmd::Uninstall { result } => {
            init_logging(false);
            #[cfg(target_os = "linux")]
            service::linux::preflight()?;
            let outcome = tokio::runtime::Runtime::new()?.block_on(service::uninstall());
            report(result, &outcome);
            outcome
        }
        Cmd::Status => {
            println!("service installed: {}", service::is_installed());
            match AgentStatus::read(&agent::default_status_path()) {
                Some(s) => {
                    println!("{}", serde_json::to_string_pretty(&s)?);
                    if let Some(v) = &s.update_available {
                        eprintln!("Outbound {v} is available. Ready to update? Visit {} when you can interrupt your relays. No changes made.", crate::updates::DOWNLOADS);
                    }
                }
                None => println!("no status file (service not running?)"),
            }
            Ok(())
        }
    }
}
