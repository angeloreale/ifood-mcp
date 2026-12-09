#!/usr/bin/env bash
# Opens the Chrome reserved for the iFood MCP.
#
#  - Its own profile (default ~/.ifood-mcp/chrome-ifood): only the iFood login lives
#    there. No passwords, e-mail or other sites of your everyday browser.
#  - Remote debugging only on this profile, on 127.0.0.1 (the server attaches to it).
#    Leave remote debugging OFF in your everyday Chrome.
#  - Plain Chrome, nothing that hides or flags automation: iFood's bot checks see a
#    normal browser, and when they ask for a human, you solve it in this window.
set -euo pipefail

PROFILE="${IFOOD_CHROME_PROFILE:-$HOME/.ifood-mcp/chrome-ifood}"
# 0 = Chrome picks a free local port and writes it to $PROFILE/DevToolsActivePort,
# which is where the server looks (IFOOD_BROWSER_ATTACH_DIR).
PORT="${IFOOD_CHROME_PORT:-0}"
CHROME="${IFOOD_BROWSER_PATH:-/usr/bin/google-chrome}"

mkdir -p "$PROFILE"
chmod 700 "$PROFILE"

exec "$CHROME" \
  --user-data-dir="$PROFILE" \
  --remote-debugging-port="$PORT" \
  --no-first-run \
  --no-default-browser-check \
  --class=ifood-mcp-chrome \
  "https://www.ifood.com.br/" "$@"
