#!/bin/bash
# Run from the checkout against an unpacked Router app, without a real login.
set -euo pipefail
cd "$(dirname "$0")/.."
app="${1:?Pass an absolute path to the unpacked .app}"
res="$app/Contents/Resources"
py="$res/Runtime/bin/python3.13"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in session.py ipsec_session.py browser_auth.py chrome_peer.py; do cmp "Backend/$f" "$res/Engine/$f"; done
cmp ThirdParty/cpyvpn/auth.py "$res/Engine/cpyvpn/auth.py"
"$py" -I -B Tests/Selective/test_factors.py "$res/Engine" "$tmp/ccc.json"
"$py" -I -B Tests/browser_flow.py "$res/Engine"
python3 -B Tests/Selective/test_ipsec_bridge.py
files=(Sources/{Core,MacOS,DNS,Lifecycle,InstallTransaction,FirstLaunch,BetaInstall,MenuComponents,OfficialGUI,CheckpointSync,MenuBeta,BrowserRouter,WorkSites,SelectiveRouter,ConnectionFlow,Certificates,CertificatePlan,CertificateWizard,TLSProbe,Diagnostics}.swift)
swiftc -D CVR_MENU_BETA -D CVR_DEMO_SINGLE -D CVR_SELECTIVE_TUN -swift-version 5 -Onone \
  -target arm64-apple-macos13.0 -module-cache-path "$PWD/.build/module-cache" \
  -framework AppKit -framework Security -framework Network "${files[@]}" Tests/Menu/main.swift -o "$tmp/Menu"
CVR_TEST_CCC_TRANSCRIPTS="$tmp/ccc.json" "$tmp/Menu"
