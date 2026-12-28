//! Installing and running the agent as an OS background service.
//!
//! * **Windows**: a service (`OutboundAgent`) running as `NT AUTHORITY\LocalService`,
//!   delayed auto-start, restarted on failure. Binary in `%ProgramFiles%\Outbound`,
//!   config/status in `%ProgramData%\Outbound` with restrictive ACLs.
//! * **Linux**: a systemd unit with `DynamicUser=yes`; the config is passed via
//!   `LoadCredential=` so only the service can read it.
//!
//! * **macOS**: a LaunchAgent owned by the current user, active during their login session.

#[cfg(target_os = "macos")]
pub mod macos;

use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(not(any(windows, target_os = "linux")))]
use anyhow::bail;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use super::AgentConfig;

pub const SERVICE_NAME: &str = "OutboundAgent";
pub const SERVICE_DISPLAY_NAME: &str = "OUTBOUND Agent";

/// Is the service registered with the OS?
pub fn is_installed() -> bool {
    #[cfg(windows)]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|m| m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS))
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("systemctl").args(["is-enabled", "--quiet", "outbound-agent.service"]).status().is_ok_and(|s| s.success())
    }
    #[cfg(target_os = "macos")]
    { macos::installed() }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// Run `exe args...` with administrator rights (UAC prompt / pkexec) and wait.
/// Returns the exit code.
pub fn run_elevated(exe: &Path, args: &[String]) -> Result<i32> {
    #[cfg(windows)]
    {
        windows::run_elevated(exe, args)
    }
    #[cfg(target_os = "linux")]
    {
        let status = Command::new("pkexec").arg(exe).args(args).status().context("running pkexec (is polkit installed?)")?;
        Ok(status.code().unwrap_or(-1))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (exe, args);
        bail!("installing the background service is not supported on this OS yet")
    }
}

/// Install (or reinstall) the service using `config_src`, then start it. Must run elevated.
pub fn install(config_src: &Path) -> Result<()> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let cfg = AgentConfig::load(config_src)?;
        let json = serde_json::to_vec_pretty(&cfg)?;
        #[cfg(windows)]
        windows::install(&json)?;
        #[cfg(target_os = "linux")]
        linux::install(&json)?;
        #[cfg(target_os = "macos")]
        macos::install(&json)?;
        let _ = std::fs::remove_file(config_src);
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = config_src;
        bail!("installing the background service is not supported on this OS yet")
    }
}

/// Unlink from the account (best effort), stop and remove the service and its files.
pub async fn uninstall() -> Result<()> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        #[cfg(target_os = "macos")]
        macos::preflight()?;
        if let Ok(cfg) = AgentConfig::load(&super::default_config_path()) {
            if let Err(e) = super::unlink(&cfg).await {
                tracing::warn!("could not tell the manager to remove this device: {e:#}");
            }
        }
        #[cfg(windows)]
        windows::uninstall()?;
        #[cfg(target_os = "linux")]
        linux::uninstall()?;
        #[cfg(target_os = "macos")]
        macos::uninstall()?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        bail!("not supported on this OS")
    }
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
pub mod windows {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use anyhow::{bail, Context, Result};
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
    use crate::agent::{data_dir, default_config_path, default_status_path, AgentConfig};

    // Well-known SIDs, so icacls works on any Windows display language.
    const SYSTEM: &str = "*S-1-5-18";
    const ADMINS: &str = "*S-1-5-32-544";
    const LOCAL_SERVICE: &str = "*S-1-5-19";
    const USERS: &str = "*S-1-5-32-545";

    fn install_dir() -> PathBuf {
        PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into())).join("Outbound")
    }

    fn icacls(path: &Path, args: &[&str]) -> Result<()> {
        let out = Command::new("icacls").arg(path).args(args).output().context("running icacls")?;
        if !out.status.success() {
            bail!("icacls {} failed: {}", path.display(), String::from_utf8_lossy(&out.stdout));
        }
        Ok(())
    }

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, access).context("opening the service manager (administrator rights needed)")
    }

    fn remove_existing() -> Result<()> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) else {
            return Ok(());
        };
        if svc.query_status()?.current_state != ServiceState::Stopped {
            let _ = svc.stop();
            let deadline = Instant::now() + Duration::from_secs(15);
            while svc.query_status()?.current_state != ServiceState::Stopped && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        svc.delete()?;
        drop(svc);
        // Deletion completes once every handle is closed.
        let deadline = Instant::now() + Duration::from_secs(10);
        while m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_ok() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    }

    pub fn install(config_json: &[u8]) -> Result<()> {
        remove_existing()?;

        // Data directory: admins/system full, the service can write status/logs, users can read status.
        let data = data_dir();
        std::fs::create_dir_all(&data)?;
        icacls(
            &data,
            &[
                "/inheritance:r",
                "/grant:r",
                &format!("{SYSTEM}:(OI)(CI)F"),
                "/grant:r",
                &format!("{ADMINS}:(OI)(CI)F"),
                "/grant:r",
                &format!("{LOCAL_SERVICE}:(OI)(CI)M"),
                "/grant:r",
                &format!("{USERS}:(OI)(CI)RX"),
            ],
        )?;

        // Config holds the device token: no inheritance, the service may only read it.
        let cfg_path = default_config_path();
        std::fs::write(&cfg_path, config_json)?;
        icacls(
            &cfg_path,
            &["/inheritance:r", "/grant:r", &format!("{SYSTEM}:F"), "/grant:r", &format!("{ADMINS}:F"), "/grant:r", &format!("{LOCAL_SERVICE}:R")],
        )?;

        // Install the binary somewhere stable (the app may be run from Downloads).
        let dir = install_dir();
        std::fs::create_dir_all(&dir)?;
        let target = dir.join("outbound-agent.exe");
        let current = std::env::current_exe()?;
        if current != target {
            std::fs::copy(&current, &target).with_context(|| format!("copying agent to {}", target.display()))?;
        }

        let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: target,
            launch_arguments: vec![OsString::from("service-run")],
            dependencies: vec![],
            account_name: Some(OsString::from("NT AUTHORITY\\LocalService")),
            account_password: None,
        };
        let svc = m.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS).context("creating the service")?;
        svc.set_description("Keeps this computer's OUTBOUND forwards connected.")?;
        let _ = svc.set_delayed_auto_start(true); // wait for networking at boot
        svc.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(15) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
            ]),
        })?;
        svc.start(&[] as &[&OsStr]).context("starting the service")?;
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        remove_existing()?;
        for p in [default_config_path(), default_status_path()] {
            let _ = std::fs::remove_file(p);
        }
        let exe = install_dir().join("outbound-agent.exe");
        if std::env::current_exe().ok().as_deref() != Some(exe.as_path()) {
            let _ = std::fs::remove_file(&exe);
        }
        Ok(())
    }

    /// ShellExecuteEx with the "runas" verb: shows the UAC prompt, waits, returns the exit code.
    pub fn run_elevated(exe: &Path, args: &[String]) -> Result<i32> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        fn wide(s: &OsStr) -> Vec<u16> {
            s.encode_wide().chain(std::iter::once(0)).collect()
        }
        let params: String = args.iter().map(|a| format!("\"{}\"", a.replace('"', ""))).collect::<Vec<_>>().join(" ");
        let verb = wide(OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let params = wide(OsStr::new(&params));
        unsafe {
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = SW_HIDE;
            if ShellExecuteExW(&mut info) == 0 {
                let code = GetLastError();
                if code == 1223 {
                    bail!("administrator permission was declined");
                }
                bail!("could not start {} as administrator (error {code})", exe.display());
            }
            if info.hProcess.is_null() {
                bail!("no process handle");
            }
            WaitForSingleObject(info.hProcess, INFINITE);
            let mut exit: u32 = 1;
            GetExitCodeProcess(info.hProcess, &mut exit);
            CloseHandle(info.hProcess);
            Ok(exit as i32)
        }
    }

    // ---- running under the Service Control Manager

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_service() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("not started by the service manager")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = service_body() {
            tracing::error!("service failed: {e:#}");
        }
    }

    fn service_body() -> Result<()> {
        let stop = Arc::new(tokio::sync::Notify::new());
        let stop_signal = stop.clone();
        let handle = service_control_handler::register(SERVICE_NAME, move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_signal.notify_one();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let set = |state: ServiceState, accept: ServiceControlAccept, code: u32| {
            handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            })
        };
        set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0)?;

        let result = (|| -> Result<()> {
            let cfg = AgentConfig::load(&default_config_path())?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            rt.block_on(async {
                tokio::select! {
                    _ = crate::agent::run(cfg, Some(default_status_path())) => {}
                    _ = stop.notified() => tracing::info!("service stopping"),
                }
            });
            rt.shutdown_timeout(Duration::from_secs(3));
            Ok(())
        })();
        let _ = std::fs::remove_file(default_status_path());
        if let Err(e) = &result {
            tracing::error!("{e:#}");
        }
        set(ServiceState::Stopped, ServiceControlAccept::empty(), if result.is_ok() { 0 } else { 1 })?;
        result
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::process::Command;

    use anyhow::{bail, Context, Result};

    const UNIT_PATH: &str = "/etc/systemd/system/outbound-agent.service";
    const CONFIG_DIR: &str = "/etc/outbound";
    const BIN_DIR: &str = "/usr/local/lib/outbound";

    fn systemctl(args: &[&str]) -> Result<()> {
        let st = Command::new("/usr/bin/systemctl").args(args).status().context("running systemctl")?;
        if !st.success() {
            bail!("systemctl {} failed", args.join(" "));
        }
        Ok(())
    }

    pub fn preflight() -> Result<()> {
        if !Path::new("/run/systemd/system").is_dir() {
            bail!("Outbound requires a running systemd system manager.");
        }
        if Command::new("/usr/bin/id").arg("-u").output()?.stdout != b"0\n" {
            bail!("Administrator access required. Run this command with sudo.");
        }
        Ok(())
    }

    pub fn restart() -> Result<()> {
        preflight()?;
        systemctl(&["restart", "outbound-agent.service"])
    }

    pub fn install(config_json: &[u8]) -> Result<()> {
        preflight()?;
        // The manager and hosting server can share this directory. Leave existing permissions intact.
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(CONFIG_DIR)?;
        let cfg = Path::new(CONFIG_DIR).join("agent.json");
        let pending = cfg.with_extension(format!("new-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&pending)?;
        if let Err(e) = file.write_all(config_json).and_then(|_| std::fs::rename(&pending, &cfg)) {
            let _ = std::fs::remove_file(&pending);
            return Err(e.into());
        }

        let current = std::env::current_exe()?;
        // Package upgrades replace /usr/bin/outbound directly. Standalone installs need a stable copy.
        let target = if current == Path::new("/usr/bin/outbound") {
            current.clone()
        } else {
            Path::new(BIN_DIR).join("outbound-agent")
        };
        if current != target {
            std::fs::create_dir_all(BIN_DIR)?;
            let tmp = target.with_extension("new");
            std::fs::copy(&current, &tmp)?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&tmp, &target)?; // atomic even while the old binary is running
        }

        let unit = format!(
            "[Unit]
Description=OUTBOUND Agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={bin} run
Restart=always
RestartSec=5
DynamicUser=yes
LoadCredential=agent.json:{cfg}
RuntimeDirectory=outbound
RuntimeDirectoryMode=0755
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
",
            bin = target.display(),
            cfg = cfg.display(),
        );
        std::fs::write(UNIT_PATH, unit)?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "outbound-agent.service"])?;
        systemctl(&["restart", "outbound-agent.service"])?;
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        if Path::new(UNIT_PATH).try_exists()? {
            systemctl(&["disable", "--now", "outbound-agent.service"])?;
            std::fs::remove_file(UNIT_PATH)?;
            systemctl(&["daemon-reload"])?;
        }
        for file in [Path::new(CONFIG_DIR).join("agent.json"), Path::new(BIN_DIR).join("outbound-agent")] {
            if file.try_exists()? {
                std::fs::remove_file(file)?;
            }
        }
        let _ = std::fs::remove_dir(CONFIG_DIR);
        let _ = std::fs::remove_dir(BIN_DIR);
        Ok(())
    }
}
