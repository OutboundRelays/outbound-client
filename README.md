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

## Preview builds

Run **Client preview** manually in GitHub Actions to test Windows, Linux and macOS. The workflow only produces test artifacts. Windows executables are unsigned and the macOS preview is ad hoc signed without notarization.

## Support

Contact support@outboundrelays.com privately for help or security reports. Keep device credentials, sign-in codes and personal information out of public issues.
