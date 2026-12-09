#!/usr/bin/env bash
# Opens the Chrome reserved for the iFood MCP.
#
#  - Its own profile (default ~/.ifood-mcp/chrome-ifood): only the iFood login lives
#    there. No passwords, e-mail or other sites of your everyday browser.
#  - Remote debugging only on this profile, on 127.0.0.1 (the server attaches to it),
#    turned on once in this window at chrome://inspect/#remote-debugging.
#    Leave remote debugging OFF in your everyday Chrome.
#  - Plain Chrome, nothing that hides or flags automation: iFood's bot checks see a
#    normal browser, and when they ask for a human, you solve it in this window.
set -euo pipefail

PROFILE="${IFOOD_CHROME_PROFILE:-$HOME/.ifood-mcp/chrome-ifood}"
# Remote debugging is turned on inside this window, at chrome://inspect/#remote-debugging
# (once; Chrome remembers it for this profile and writes DevToolsActivePort there).
# Starting Chrome with --remote-debugging-port instead makes Cloudflare loop forever
# on "Um momento…". IFOOD_CHROME_PORT forces the flag anyway (e.g. for tests).
PORT="${IFOOD_CHROME_PORT:-}"
CHROME="${IFOOD_BROWSER_PATH:-/usr/bin/google-chrome}"

mkdir -p "$PROFILE"
chmod 700 "$PROFILE"

extra=()
[ -n "$PORT" ] && extra+=("--remote-debugging-port=$PORT")

exec "$CHROME" \
  --user-data-dir="$PROFILE" \
  "${extra[@]}" \
  --no-first-run \
  --no-default-browser-check \
  --class=ifood-mcp-chrome \
  "https://www.ifood.com.br/" "$@"
