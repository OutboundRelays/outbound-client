//! User LaunchAgent shared by the desktop app and Homebrew CLI.
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const LABEL: &str = "com.outboundrelays.agent";

fn library() -> PathBuf {
    std::env::home_dir()
        .expect("macOS user home directory")
        .join("Library")
}

pub fn data_dir() -> PathBuf {
    library().join("Application Support/Outbound")
}

fn plist() -> PathBuf {
    library()
        .join("LaunchAgents")
        .join(format!("{LABEL}.plist"))
}

pub fn installed() -> bool {
    plist().is_file() && data_dir().join("agent.json").is_file()
}

fn domain() -> Result<String> {
    let uid: u32 = String::from_utf8(Command::new("/usr/bin/id").arg("-u").output()?.stdout)?
        .trim()
        .parse()?;
    if uid == 0 {
        bail!("Run Outbound as the signed-in Mac user without sudo.");
    }
    Ok(format!("gui/{uid}"))
}

fn launchctl(args: &[&str]) -> Result<()> {
    let out = Command::new("/bin/launchctl").args(args).output()?;
    if !out.status.success() {
        bail!(
            "launchctl {} failed ({}): {}",
            args[0],
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn preflight() -> Result<()> {
    launchctl(&["print", &domain()?])
        .context("Sign in to your Mac desktop before setting up Outbound")
}

fn stop(domain: &str) -> Result<()> {
    let job = format!("{domain}/{LABEL}");
    if launchctl(&["print", &job]).is_ok() {
        launchctl(&["bootout", &job])?;
    }
    Ok(())
}

fn start(domain: &str) -> Result<()> {
    launchctl(&["enable", &format!("{domain}/{LABEL}")])?;
    launchctl(&[
        "bootstrap",
        domain,
        plist().to_str().context("Invalid LaunchAgent path")?,
    ])
}

pub fn restart() -> Result<()> {
    // A Homebrew upgrade can remove the old LaunchAgent while retaining the device link.
    let saved = super::AgentConfig::load(&data_dir().join("agent.json"))
        .context("Run outbound login to link this Mac first")?;
    install(&serde_json::to_vec(&saved)?)
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Err(err) = file.write_all(data).and_then(|_| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(tmp);
        return Err(err.into());
    }
    Ok(())
}

pub fn install(config: &[u8]) -> Result<()> {
    preflight()?;
    let domain = domain()?;
    let exe = std::env::current_exe()?.canonicalize()?;
    let dir = exe.parent().context("Missing installation directory")?;
    // The Homebrew symlink and Outbound.app both resolve to Contents/MacOS.
    let agent = if dir.join("outbound").is_file() {
        dir.join("outbound")
    } else {
        dir.join("outbound-agent")
    };
    if !agent.is_file() || agent.to_string_lossy().contains("/AppTranslocation/") {
        bail!("Move Outbound.app to Applications and reopen it before signing in.");
    }
    let path = plist();
    fs::create_dir_all(path.parent().unwrap())?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(data_dir())?;
    fs::set_permissions(data_dir(), fs::Permissions::from_mode(0o700))?;
    // Let plutil encode paths including spaces, XML characters and Unicode.
    let spec = serde_json::json!({
        "Label": LABEL, "RunAtLoad": true, "KeepAlive": true, "ThrottleInterval": 10,
        "ProgramArguments": [agent, "run"],
    });
    let json = data_dir().join(format!("launch-{}.json", std::process::id()));
    write_private(&json, &serde_json::to_vec(&spec)?)?;
    let xml = Command::new("/usr/bin/plutil")
        .args(["-convert", "xml1", "-o", "-"])
        .arg(&json)
        .output()?;
    fs::remove_file(json)?;
    if !xml.status.success() {
        bail!("Unable to create the Outbound LaunchAgent property list.");
    }
    let cfg = data_dir().join("agent.json");
    let previous = (fs::read(&cfg).ok(), fs::read(&path).ok());
    stop(&domain)?;
    let result = write_private(&cfg, config)
        .and_then(|_| write_private(&path, &xml.stdout))
        .and_then(|_| start(&domain));
    if result.is_err() {
        let restore = previous.0.is_some() && previous.1.is_some();
        for (file, old) in [(cfg, previous.0), (path, previous.1)] {
            match old {
                Some(data) => write_private(&file, &data)?,
                None => remove(&file)?,
            }
        }
        if restore {
            start(&domain)?;
        }
    }
    result
}

fn remove(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

pub fn uninstall() -> Result<()> {
    stop(&domain()?)?;
    remove(&plist())?;
    for file in ["agent.json", "status.json", "status.json.tmp"] {
        remove(&data_dir().join(file))?;
    }
    let _ = fs::remove_dir(data_dir());
    Ok(())
}
