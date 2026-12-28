//! `outbound-agent`: the background service and its install helpers, as a standalone
//! program (used on Linux). On Windows the desktop app answers the same commands.

fn main() -> anyhow::Result<()> {
    outbound_client::agent::cli::main()
}
