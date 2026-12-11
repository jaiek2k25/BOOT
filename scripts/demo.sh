#!/usr/bin/env bash
# BOOT demo: from a fresh clone to a working appliance in one command.
#
#   ./scripts/demo.sh              four scenarios, then serve the UI
#   ./scripts/demo.sh --check      four scenarios only, then exit (CI-friendly)
#   ./scripts/demo.sh --mode offline|online|scripted
#   ./scripts/demo.sh --preview    bind 0.0.0.0 so a remote browser can reach it
#                                  (containers and sandboxes only; still needs
#                                   the token, still Host-checked)
#   ./scripts/demo.sh --fetch-model  download + verify the 397 MB offline weights
#                                  (one extra command, only if you want a real
#                                   local model; the demo works without it)
#
# What it does, in order, and it says each step out loud:
#   1. create .venv if missing, install the small dependencies
#   2. work out which brain to use and TELL YOU, before running anything
#   3. run the four scenarios (the product's own self-check)
#   4. start the UI on 127.0.0.1 and print the URL with its token
#
# It downloads no model. If you have neither weights nor a key it runs the
# deterministic replay, which still exercises every real decision path.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="${PY:-$ROOT/.venv/bin/python}"
MODE="auto"
CHECK_ONLY=0
PREVIEW=0
FETCH_MODEL=0
PORT_FILE="$ROOT/boot-ui.endpoint"

while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK_ONLY=1 ;;
    --preview) PREVIEW=1 ;;
    --fetch-model) FETCH_MODEL=1 ;;
    --mode) MODE="${2:?--mode needs a value}"; shift ;;
    --mode=*) MODE="${1#*=}" ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }

say "1/4  Python environment"
if [ ! -x "$PY" ]; then
  note "no .venv yet; creating it"
  python3 -m venv .venv
  "$ROOT/.venv/bin/pip" install --quiet --upgrade pip
  "$ROOT/.venv/bin/pip" install --quiet fastapi uvicorn python-multipart pyyaml httpx pytest cryptography
  PY="$ROOT/.venv/bin/python"
else
  note "using $PY"
fi
"$PY" -c 'import sys; assert sys.version_info >= (3, 10), sys.version'

say "2/4  Choosing a model backend"
if [ "$FETCH_MODEL" -eq 1 ]; then
  if compgen -G "models/*.gguf" >/dev/null; then
    note "weights already present; skipping the download"
  else
    # Install the runtime FIRST. Fetching 397 MB and only then discovering that
    # llama-cpp-python is missing is the worst possible order for a first-time
    # user, and it was the order this script used.
    if ! "$PY" -c 'import llama_cpp' 2>/dev/null; then
      note "the offline model needs llama-cpp-python (compiles from source, 10-20 min)"
      note "installing it now; this is the slow step, not the download"
      "$PY" -m pip install --quiet llama-cpp-python || {
        echo "error: could not install llama-cpp-python." >&2
        echo "  try: $PY -m pip install llama-cpp-python" >&2
        echo "  or skip the local model and use a key: export NVIDIA_API_KEY=nvapi-..." >&2
        exit 1
      }
    fi
    note "fetching + verifying the pinned weights (~30 s, 397 MB)"
    "$PY" scripts/fetch_model.py --models models
  fi
fi

# If weights are on disk but the runtime is not, say so now, in one line, with
# the fix - rather than letting the scenario step discover it.
if compgen -G "models/*.gguf" >/dev/null && ! "$PY" -c 'import llama_cpp' 2>/dev/null; then
  note "weights are present but llama-cpp-python is not installed."
  note "  $PY -m pip install llama-cpp-python     # or use --mode scripted"
fi
# Ask the same code the product uses, so the demo cannot disagree with it.
BACKEND_INFO="$("$PY" - "$MODE" <<'PY'
import sys
from core.runtime import select_backends
sel = select_backends("models", mode=sys.argv[1])
print(sel.kind)
print(sel.note)
print("online" if sel.is_online else "offline")
PY
)"
KIND="$(printf '%s\n' "$BACKEND_INFO" | sed -n 1p)"
NOTE="$(printf '%s\n' "$BACKEND_INFO" | sed -n 2p)"
PRIVACY="$(printf '%s\n' "$BACKEND_INFO" | sed -n 3p)"

note "backend : $KIND"
note "model   : $NOTE"
case "$PRIVACY" in
  online) note "privacy : ONLINE - source text is sent to NVIDIA (you set NVIDIA_API_KEY)" ;;
  *)      note "privacy : offline - nothing leaves this machine" ;;
esac
case "$KIND" in
  nvidia) note "cost    : free tier is ~40 requests/min; each read is one request" ;;
  llamacpp) note "cost    : local CPU, a few seconds per read on a laptop" ;;
  scripted)
    note "note    : no weights and no key, so this is a deterministic replay."
    note "          It proves the executor and audit path, not model quality."
    note "          Add weights:   python scripts/fetch_model.py --models models"
    note "          Or use a key:  export NVIDIA_API_KEY=nvapi-...  (build.nvidia.com, free)"
    ;;
esac

say "3/4  Four scenarios"
# For online/offline this also probes the brain for real: one round trip, so a
# green run cannot be a statement about a config file that was never used.
"$PY" agent_core.py --backend "$MODE"

if [ "$CHECK_ONLY" -eq 1 ]; then
  say "done (--check): scenarios passed"
  exit 0
fi

say "4/4  Serving the UI"
rm -f "$PORT_FILE"
note "127.0.0.1 only. The token in the URL is the only way in."
note "Press Ctrl-C to stop. The endpoint file is removed on exit."

# Start the server in the background so we can print the URL once the endpoint
# file appears, instead of making the user find it.
HOST="127.0.0.1"
EXTRA_ARGS=()
if [ "$PREVIEW" -eq 1 ]; then
  HOST="0.0.0.0"
  # The browser arrives with a hostname we cannot know in advance: preview
  # containers embed the port in it. So accept one bounded domain suffix, which
  # is still an allowlist: "e2b.app.evil.com" does not end with ".e2b.app".
  HOSTNAME_GUESS="${PREVIEW_HOST:-localhost}"
  DOMAIN="${PREVIEW_DOMAIN:-}"
  if [ -n "$DOMAIN" ]; then
    EXTRA_ARGS=(--host "$HOST" --allow-host "$HOSTNAME_GUESS" --allow-host-suffix "$DOMAIN")
    note "preview mode: binding $HOST, accepting Host: $HOSTNAME_GUESS or *.$DOMAIN"
  else
    EXTRA_ARGS=(--host "$HOST" --allow-host "$HOSTNAME_GUESS")
    note "preview mode: binding $HOST, accepting Host: $HOSTNAME_GUESS"
  fi
fi
"$PY" -m core.ui.app --mode "$MODE" "${EXTRA_ARGS[@]}" >/tmp/boot-demo.log 2>&1 &
SERVER_PID=$!
cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  rm -f "$PORT_FILE"
}
trap cleanup EXIT INT TERM

for _ in $(seq 1 100); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.1
done

if [ ! -s "$PORT_FILE" ]; then
  note "server did not start; log follows"
  sed -n '1,40p' /tmp/boot-demo.log >&2
  exit 1
fi

HOST="$(sed -n 1p "$PORT_FILE")"
PORT="$(sed -n 2p "$PORT_FILE")"
TOKEN="$(sed -n 3p "$PORT_FILE")"
say "OPEN THIS"
printf '\n    http://%s:%s/?token=%s\n\n' "$HOST" "$PORT" "$TOKEN"
note "A browser cannot be opened from here, so copy that line."

wait "$SERVER_PID"
