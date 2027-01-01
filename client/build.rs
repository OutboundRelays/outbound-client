//! Windows: the executable's icon and the details shown in its file properties.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/outbound.ico");
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
            return;
        }
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/outbound.ico");
        res.set("ProductName", "Outbound");
        res.set("CompanyName", "Outbound Relays");
        res.set("FileDescription", "Outbound");
        res.set("OriginalFilename", "OUTBOUND.exe");
        if let Err(e) = res.compile() {
            // E.g. no Windows SDK resource compiler: build anyway, with the default icon.
            println!("cargo:warning=executable icon not embedded: {e}");
        }
    }
}
