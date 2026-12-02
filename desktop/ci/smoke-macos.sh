#!/usr/bin/env bash
# Smoke test of the built macOS app on a GitHub macOS runner (no network, no account, no secrets).
# Usage: smoke-macos.sh "<path>/Office Unbound.app" <expected version> <arm64|x86_64> <report.md>
# Checks: bundle layout and architecture, the embedded sync engine (upstream signature intact, it runs), the agent alone
# (private socket, --status, --quit), and the GUI starting the agent by itself.
set -euo pipefail
app=$1 want=$2 arch=$3 report=$4
fail=0
ok() { echo "PASS $*"; echo "| PASS | $* |" >> "$report"; }
bad() { echo "FAIL $*"; echo "| FAIL | $* |" >> "$report"; fail=1; }
printf '## macOS smoke (%s)\n\n| Result | Check |\n|---|---|\n' "$arch" > "$report"

macos="$app/Contents/MacOS" eng="$app/Contents/Resources/engine/OpenCloud.app"
for b in office-unbound ou-agent; do
  if [ -x "$macos/$b" ] && lipo -archs "$macos/$b" | grep -qw "$arch"; then ok "$b present, $arch"; else bad "$b missing or not $arch"; fi
done
v=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist" || true)
case "$want" in "$v"*|*"$v"*) ok "bundle version $v (expected $want)";; *) bad "bundle version $v, expected $want";; esac
if codesign --verify --deep --strict "$eng" 2>/dev/null; then ok "embedded OpenCloud.app keeps its upstream signature"; else bad "embedded OpenCloud.app signature broken"; fi
if codesign --verify "$app" 2>/dev/null; then ok "app bundle signature (ad hoc) valid"; else bad "app bundle signature invalid"; fi
ev=$("$eng/Contents/MacOS/opencloudcmd" --version 2>&1 | head -n 3 | tr '\n' ' ' || true)
if echo "$ev" | grep -q '[0-9]\.[0-9]'; then ok "opencloudcmd runs: ${ev:0:80}"; else bad "opencloudcmd did not run: ${ev:0:120}"; fi

# The agent alone, with a throwaway data folder.
home=$(mktemp -d); export OU_DESKTOP_HOME="$home/data"
"$macos/ou-agent" --version >/dev/null && ok "ou-agent --version" || bad "ou-agent --version"
"$macos/ou-agent" --background > "$home/agent.out" 2>&1 &
apid=$!
for _ in $(seq 1 50); do [ -S "$(cat "$OU_DESKTOP_HOME/agent.endpoint" 2>/dev/null || echo /nonexistent)" ] && break; sleep 0.2; done
sock=$(cat "$OU_DESKTOP_HOME/agent.endpoint" 2>/dev/null || true)
if [ -n "$sock" ] && [ -S "$sock" ]; then
  m=$(stat -f '%Lp' "$sock"); d=$(stat -f '%Lp' "$(dirname "$sock")")
  [ "$m" = 600 ] && [ "$d" = 700 ] && ok "agent socket private (socket $m, folder $d)" || bad "agent socket mode $m, folder $d"
else
  bad "agent did not publish its endpoint"
fi
"$macos/ou-agent" --status >/dev/null 2>&1 && ok "ou-agent --status answers" || bad "ou-agent --status"
"$macos/ou-agent" --quit >/dev/null 2>&1 || true
for _ in $(seq 1 50); do kill -0 "$apid" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$apid" 2>/dev/null; then bad "agent did not stop on --quit"; kill "$apid" || true; else ok "agent stops on --quit"; fi

# The GUI starts the agent itself (window shown on the runner's session).
"$macos/office-unbound" > "$home/gui.out" 2>&1 &
gpid=$!
started=0
for _ in $(seq 1 100); do "$macos/ou-agent" --status >/dev/null 2>&1 && { started=1; break; }; sleep 0.3; done
[ "$started" = 1 ] && ok "GUI started the background agent" || bad "GUI did not start the agent"
kill -0 "$gpid" 2>/dev/null && ok "GUI still running after start" || { bad "GUI exited"; tail -n 20 "$home/gui.out" || true; }
"$macos/ou-agent" --quit >/dev/null 2>&1 || true
kill "$gpid" 2>/dev/null || true
rm -rf "$home"
exit $fail
