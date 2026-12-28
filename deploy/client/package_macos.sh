#!/bin/bash
# Run on macOS. Only --release submits a signed build to Apple's notary service.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(uname -s) == Darwin ]] || { echo "Build on a Mac with Xcode tools" >&2; exit 1; }
case ${1:-} in
  --release)
    : "${MACOS_SIGN_IDENTITY:?Set the Developer ID Application signing identity}"
    : "${MACOS_NOTARY_PROFILE:?Set the notarytool keychain profile}"
    signing=(--options runtime --timestamp --sign "$MACOS_SIGN_IDENTITY")
    output="$PWD/downloads/macos" ;;
  --test)
    signing=(--sign -)
    output="$PWD/target/mac-preview" ;;
  *) echo "Usage: bash deploy/client/package_macos.sh --test|--release" >&2; exit 2 ;;
esac
export MACOSX_DEPLOYMENT_TARGET=13.0
export OUTBOUND_DEFAULT_URL="${OUTBOUND_DEFAULT_URL:-https://app.outboundrelays.com}"
[[ $OUTBOUND_DEFAULT_URL =~ ^https://[a-zA-Z0-9.-]+$ ]] || { echo "Use an HTTPS app origin" >&2; exit 2; }
version=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="outbound-client"))')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Outbound.app"
bin="$app/Contents/MacOS"
mkdir -p "$bin" "$app/Contents/Resources" "$work/Outbound.iconset"
for arch in aarch64 x86_64; do
  cargo build --locked --release --target "$arch-apple-darwin" -p outbound-client
done
# Default macOS volumes are case-insensitive. Keep the public CLI name and
# give the GUI its own distinct filename, including on the extracted volume.
desktop=OutboundDesktop
for item in outbound-client outbound-agent; do
  name=$desktop
  if [[ $item == outbound-agent ]]; then name=outbound; fi
  lipo -create "target/aarch64-apple-darwin/release/$item" "target/x86_64-apple-darwin/release/$item" -output "$bin/$name"
  lipo "$bin/$name" -verify_arch arm64 x86_64
done
[[ -x $bin/$desktop && -x $bin/outbound && ! $bin/$desktop -ef $bin/outbound ]] || {
  echo "The desktop app and CLI must be separate executables" >&2
  exit 1
}
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    suffix=""
    if [[ $scale == 2 ]]; then suffix="@2x"; fi
    px=$((size * scale))
    sips -z "$px" "$px" client/assets/outbound-icon.png --out "$work/Outbound.iconset/icon_${size}x${size}$suffix.png" >/dev/null
  done
done
iconutil -c icns "$work/Outbound.iconset" -o "$app/Contents/Resources/Outbound.icns"
python3 - "$app" "$version" "$desktop" <<'PY'
import plistlib, sys
from pathlib import Path
app, version, desktop = sys.argv[1:]
(Path(app) / 'Contents/Info.plist').write_bytes(plistlib.dumps(dict(
    CFBundleName='Outbound', CFBundleDisplayName='Outbound', CFBundleExecutable=desktop,
    CFBundleIdentifier='com.outboundrelays.desktop', CFBundleIconFile='Outbound.icns',
    CFBundlePackageType='APPL', CFBundleShortVersionString=version, CFBundleVersion=version,
    LSMinimumSystemVersion='13.0', NSHighResolutionCapable=True,
)))
PY
codesign --force "${signing[@]}" --identifier com.outboundrelays.agent "$bin/outbound"
codesign --force "${signing[@]}" "$app"
codesign --verify --deep --strict "$app"
"$bin/outbound" login --help
"$bin/$desktop" run --help
if [[ $1 == --release ]]; then
  ditto -c -k --keepParent "$app" "$work/submit.zip"
  xcrun notarytool submit "$work/submit.zip" --keychain-profile "$MACOS_NOTARY_PROFILE" --wait
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  spctl --assess --type execute "$app"
fi
mkdir -p "$output/Casks"
name=outbound-app-macos-universal.zip
ditto -c -k --keepParent "$app" "$work/$name"
cp "$work/$name" "$output/$name"
cd "$output"
shasum -a 256 "$name" > "$name.sha256"
printf '%s\n' "$version" > "$name.version"
printf '%s\n' "$OUTBOUND_DEFAULT_URL" > "$name.manager"
sha=$(cut -d' ' -f1 "$name.sha256")
cat > Casks/outbound.rb <<RUBY
cask "outbound" do
  version "$version"
  sha256 "$sha"

  url "$OUTBOUND_DEFAULT_URL/downloads/$name"
  name "Outbound"
  desc "Connect local services to Outbound relays"
  homepage "https://outboundrelays.com/"

  depends_on macos: ">= :ventura"

  app "Outbound.app"
  binary "#{appdir}/Outbound.app/Contents/MacOS/outbound"

  uninstall launchctl: "com.outboundrelays.agent",
            quit:      "com.outboundrelays.desktop",
            delete:    "~/Library/LaunchAgents/com.outboundrelays.agent.plist"

  zap trash: "~/Library/Application Support/Outbound"

  caveats <<~EOS
    Open Outbound or run outbound login from your Mac desktop.
    After an upgrade, run outbound restart to resume an existing connection.
    Run outbound uninstall before removing the app to unlink your device.
  EOS
end
RUBY
ruby -c Casks/outbound.rb
echo "Built $output/$name"
