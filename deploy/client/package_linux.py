"""Build Debian packages from native or cross-compiled Linux binaries (Python 3.11+)."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
MANAGER = os.environ.get("OUTBOUND_DEFAULT_URL", "https://app.outboundrelays.com")
ARCHES = {"x64": ("amd64", 62), "arm64": ("arm64", 183)}

# Package removal stops the service. Leave linking credentials intact on upgrades
# and ordinary removal. Explicit purge clears local credentials without network access.
POSTINST = """#!/bin/sh
set -eu
if [ "$1" = configure ] && [ -d /run/systemd/system ] && [ -f /etc/systemd/system/outbound-agent.service ]; then
    systemctl daemon-reload
    if systemctl is-enabled --quiet outbound-agent.service; then
        systemctl restart outbound-agent.service
    fi
fi
"""
PRERM = """#!/bin/sh
set -eu
if [ "$1" = remove ] && [ -f /etc/systemd/system/outbound-agent.service ]; then
    if [ -d /run/systemd/system ]; then systemctl disable --now outbound-agent.service; fi
    rm -f /etc/systemd/system/outbound-agent.service
    if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
fi
"""
POSTRM = """#!/bin/sh
set -eu
if [ "$1" = purge ]; then
    rm -f /etc/outbound/agent.json
    rmdir /etc/outbound 2>/dev/null || true
fi
"""
LAUNCHER = """[Desktop Entry]
Type=Application
Name=Outbound
Comment=Link this computer and view relay status
Exec=/usr/bin/outbound-client
Icon=outbound
Terminal=false
Categories=Network;
"""


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for path, data, mode in files:
            info = tarfile.TarInfo("./" + path)
            info.mode, info.size = mode, len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def member(name, data):
    # Debian binary package format uses short ar member names, even byte alignment.
    header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n"
    return header.encode() + data + (b"\n" if len(data) % 2 else b"")


def package(binaries, out, arch, desktop):
    deb_arch, machine = ARCHES[arch]

    def binary(name):
        data = (binaries / name).read_bytes()
        if MANAGER.encode() not in data:
            raise ValueError(f"Rebuild {name} with OUTBOUND_DEFAULT_URL={MANAGER} before packaging")
        if data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != machine:
            raise ValueError(f"{name} is not a Linux {arch} executable")
        return data

    files = [("usr/bin/outbound", binary("outbound-agent"), 0o755)]
    deps = "systemd (>= 247), libc6 (>= 2.35), libgcc-s1, ca-certificates"
    if desktop:
        files += [
            ("usr/bin/outbound-client", binary("outbound-client"), 0o755),
            ("usr/share/applications/outbound.desktop", LAUNCHER.encode(), 0o644),
            ("usr/share/pixmaps/outbound.png", (ROOT / "client/assets/outbound-icon.png").read_bytes(), 0o644),
        ]
        deps += ", pkexec | policykit-1, xdg-utils, libxkbcommon0, libx11-6, libxcursor1, libxi6, libxrandr2, libgl1, libegl1, libwayland-client0"
    variant, other = ("desktop", "terminal") if desktop else ("terminal", "desktop")
    control = f"""Package: outbound-{variant}
Version: {VERSION}
Architecture: {deb_arch}
Maintainer: Outbound <support@outboundrelays.com>
X-Outbound-Manager: {MANAGER}
Section: net
Priority: optional
Depends: {deps}
Conflicts: outbound-{other}
Description: Outbound relay client ({variant})
 Connect local services to Outbound relays using a systemd background agent.
"""
    metadata = archive([("control", control.encode(), 0o644), ("postinst", POSTINST.encode(), 0o755),
                        ("prerm", PRERM.encode(), 0o755), ("postrm", POSTRM.encode(), 0o755)])
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"outbound-app-{'linux' if desktop else 'terminal'}-{arch}.deb"
    data = b"!<arch>\n" + member("debian-binary", b"2.0\n") + member("control.tar.gz", metadata) + member("data.tar.gz", archive(files))
    path.write_bytes(data)
    path.with_suffix(".deb.sha256").write_text(f"{hashlib.sha256(data).hexdigest()}  {path.name}\n", newline="\n")
    print(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--arch", required=True, choices=ARCHES)
    parser.add_argument("--desktop", action="store_true", help="also package the graphical client")
    parser.add_argument("--out", type=Path, default=ROOT / "downloads/linux")
    args = parser.parse_args()
    package(args.binaries, args.out, args.arch, False)
    if args.desktop:
        package(args.binaries, args.out, args.arch, True)
