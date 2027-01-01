# Outbound client

The Outbound desktop app links a device to your [Outbound account](https://app.outboundrelays.com). The background agent connects your local services to relays you configure in the dashboard.

## Build from source

Install stable Rust with Cargo. On Windows, install the MSVC C++ build tools and Windows SDK. On macOS, install Xcode Command Line Tools. See the [build workflow](.github/workflows/preview.yml) for Ubuntu packages.

```sh
cargo test --workspace --locked
cargo build --release --locked -p outbound-client
```

The desktop app and agent are in `target/release`. To build just the agent on a headless machine, run

```sh
cargo build --release --locked -p outbound-client --no-default-features --bin outbound-agent
```

## Docker preview

Use Docker Engine on Linux or Docker Desktop on a Mac (Intel or Apple Silicon).
On Docker Desktop 4.34 or newer, enable **Settings → Resources → Network → Enable host networking** and restart Docker Desktop.
The agent uses the host network so it can reach services at `127.0.0.1`. It only accepts loopback targets by default.

From this repository's root, build and link once.

```sh
docker compose build
docker compose run --rm outbound login --name "My Mac"
```

Follow the printed URL, sign in and approve only if the codes match. Then start the agent.

```sh
docker compose up -d
docker compose exec outbound outbound status
docker compose logs -f outbound
```

Choose the linked device in the Outbound dashboard. For a service listening on port 8080 on your Mac, set the target to `127.0.0.1:8080`. Keep Docker running while using relays.

Use `docker compose down` to stop. The named volume contains the device credential. Keep it private and use a separate volume for each device. To remove a device permanently, revoke it in the dashboard before removing its volume.

Updates are manual. Pull the new source, rebuild and run `docker compose up -d` during a maintenance window. Replacing the container interrupts connections.

## Preview builds

Run **Client preview** manually in GitHub Actions to test Windows, Linux and macOS. The workflow only produces test artifacts. The macOS preview is ad hoc signed without notarization.

For Windows preview packages, run `./deploy/client/package_windows.ps1` from PowerShell. It builds the desktop app and agent and self-signs copies in `downloads/windows`. Raw Cargo outputs are unsigned. The script creates or reuses a non-exportable key in the current user's personal certificate store. Each hosted runner gets its own temporary key. Windows does not trust these signatures by default. Anyone can self-sign using the same display name, so verify downloads against the published release checksums.

## Support

Contact support@outboundrelays.com privately for help or security reports. Keep device credentials, sign-in codes and personal information out of public issues.
