#!/bin/bash
# BLUESHIFT launcher: start the local server if needed, then open the dashboard.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

# Load optional local configuration (BLUESHIFT_LLM_URL, BLUESHIFT_MODEL, ...).
if [ -f "$DIR/.env" ]; then
  set -a
  . "$DIR/.env"
  set +a
fi

PORT="${BLUESHIFT_PORT:-8137}"
PY="$DIR/.venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "No virtualenv found at .venv — set it up first:" >&2
  echo "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

if ! curl -s -m 2 "http://127.0.0.1:${PORT}/api/state" >/dev/null 2>&1; then
  if [ "$(uname -s)" = "Darwin" ] || [ -d "$HOME/Library/Logs" ]; then
    LOG_DIR="$HOME/Library/Logs"
  else
    LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/blueshift"
  fi
  mkdir -p "$LOG_DIR"
  nohup "$PY" -m uvicorn app.server:app --host 127.0.0.1 --port "$PORT" \
    > "$LOG_DIR/blueshift.log" 2>&1 &
  for _ in $(seq 1 40); do
    curl -s -m 2 "http://127.0.0.1:${PORT}/api/state" >/dev/null 2>&1 && break
    sleep 0.25
  done
fi

URL="http://127.0.0.1:${PORT}/"
if command -v open >/dev/null 2>&1; then
  open "$URL"
elif command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$URL"
else
  echo "BLUESHIFT running at $URL"
fi
