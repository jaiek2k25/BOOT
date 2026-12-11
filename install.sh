#!/usr/bin/env bash
# BOOT installer. For someone who bought this, not someone who wrote it.
#
#   ./install.sh                  install into ~/.local/share/boot
#   ./install.sh --prefix DIR     install into DIR
#   ./install.sh --no-model       skip the 397 MB model download
#
# What it does, in order, and it says each step out loud:
#   1. check this machine can run BOOT at all (python version, disk space)
#   2. copy the files somewhere permanent, so the clone can be deleted
#   3. create a private Python environment and install dependencies
#   4. fetch and verify the model weights, if you want them
#   5. create a 'boot' command you can run from anywhere
#   6. verify the installation and print how to use it
#
# What it does NOT do:
#   * need root. Everything goes in your home directory.
#   * send anything anywhere, unless you asked for the online model.
#   * install the model runtime unless you ask for the offline model, because
#     that compiles C++ for several minutes.
#
# Uninstall: rm -rf the prefix (default ~/.local/share/boot) and the 'boot'
# command it names at the end. Nothing else is touched.
set -euo pipefail

SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${BOOT_PREFIX:-$HOME/.local/share/boot}"
WITH_MODEL=1
SKIP_MODEL=0

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }
fail() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)   PREFIX="${2:?--prefix needs a directory}"; shift ;;
    --prefix=*) PREFIX="${1#*=}" ;;
    --no-model) SKIP_MODEL=1 ;;
    -h|--help)  sed -n '2,26p' "$0"; exit 0 ;;
    *) fail "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

say "1/6  Checking this machine"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || fail \
  "Python 3 is not installed. Install it first:
    Ubuntu/Debian:  sudo apt install python3 python3-venv
    macOS:          brew install python3   (or python.org)
  Then run this installer again."

PYVER="$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
"$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || \
  fail "Python 3.10 or newer is required; this is $PYVER."
note "python      : $PY $PYVER"

"$PY" -c 'import venv' 2>/dev/null || fail \
  "This Python has no 'venv' module. On Debian/Ubuntu:
    sudo apt install python3-venv"

# Disk: the model alone is 397 MB. Refuse early rather than fail halfway.
TARGET_PARENT="$(dirname "$PREFIX")"
mkdir -p "$TARGET_PARENT"
AVAIL_KB="$(df -Pk "$TARGET_PARENT" | awk 'NR==2 {print $4}')"
NEED_KB=$(( SKIP_MODEL == 1 ? 200000 : 900000 ))
if [ -n "$AVAIL_KB" ] && [ "$AVAIL_KB" -lt "$NEED_KB" ]; then
  fail "not enough disk space at $TARGET_PARENT.
    need about $((NEED_KB / 1000)) MB, have $((AVAIL_KB / 1000)) MB.
    Free some space, or run with --no-model to skip the 397 MB model."
fi
note "disk        : $((AVAIL_KB / 1000)) MB free at $TARGET_PARENT"
note "installing  : $PREFIX"

say "2/6  Copying the program"
if [ -e "$PREFIX" ]; then
  note "an install already exists there; replacing the program files"
  # Keep models/ and boot-memory.db: re-running the installer must not throw
  # away the user's data or make them download 397 MB again.
  KEEP="$(mktemp -d)"
  for item in models boot-memory.db; do
    [ -e "$PREFIX/$item" ] && cp -a "$PREFIX/$item" "$KEEP/" 2>/dev/null || true
  done
  rm -rf "$PREFIX"
  mkdir -p "$PREFIX"
  mv "$KEEP"/* "$PREFIX"/ 2>/dev/null || true
  rmdir "$KEEP" 2>/dev/null || true
else
  mkdir -p "$PREFIX"
fi

# Copy only what runs. Tests, git history and the build outputs stay behind.
for item in agent_core.py schemas.py core executor packs policies scripts \
            models pyproject.toml README.md PLAIN.md WALKTHROUGH.md DEMO.md \
            PITCH.md AGENTS.md; do
  [ -e "$SOURCE/$item" ] && cp -a "$SOURCE/$item" "$PREFIX/" || true
done
mkdir -p "$PREFIX/papers"
[ -f "$PREFIX/papers/README.md" ] || cp "$SOURCE/papers/README.md" "$PREFIX/papers/" 2>/dev/null || true
note "copied $(find "$PREFIX" -type f | wc -l | tr -d ' ') files"

say "3/6  Creating a private Python environment"
if [ ! -x "$PREFIX/.venv/bin/python" ]; then
  "$PY" -m venv "$PREFIX/.venv"
fi
"$PREFIX/.venv/bin/pip" install --quiet --upgrade pip
note "installing the small dependencies (about 20 seconds)"
"$PREFIX/.venv/bin/pip" install --quiet \
  fastapi uvicorn python-multipart pyyaml cryptography sqlite-vec 2>/dev/null || \
  "$PREFIX/.venv/bin/pip" install --quiet \
    fastapi uvicorn python-multipart pyyaml cryptography
note "done"

if [ "$SKIP_MODEL" -eq 0 ]; then
  say "4/6  Installing the offline model"
  if compgen -G "$PREFIX/models/*.gguf" >/dev/null; then
    note "weights already present; skipping the download"
  else
    if ! "$PREFIX/.venv/bin/python" -c 'import llama_cpp' 2>/dev/null; then
      note "the model runtime compiles from source. This is the slow step:"
      note "expect 5-15 minutes, and a lot of compiler output."
      note "(If it fails, re-run with --no-model and use an API key instead.)"
      "$PREFIX/.venv/bin/pip" install llama-cpp-python || {
        note "could not build llama-cpp-python."
        note "BOOT still installs; run it with an NVIDIA key, or fix the build later:"
        note "  $PREFIX/.venv/bin/pip install llama-cpp-python"
        SKIP_INSTALL=1
      }
    fi
    if [ "${SKIP_INSTALL:-0}" -eq 0 ]; then
      note "downloading and verifying 397 MB of weights (about 30 seconds on a good line)"
      ( cd "$PREFIX" && "$PREFIX/.venv/bin/python" scripts/fetch_model.py --models models ) || {
        note "the weights could not be fetched or did not verify."
        note "BOOT is installed and will run with an API key instead."
        note "To retry later:  cd $PREFIX && .venv/bin/python scripts/fetch_model.py --models models"
      }
    fi
  fi
else
  say "4/6  Offline model skipped (--no-model)"
  note "BOOT will use NVIDIA_API_KEY if you set one, otherwise a deterministic"
  note "replay that proves the safety path but does not read papers."
  note "To add the model later:  cd $PREFIX && .venv/bin/python scripts/fetch_model.py --models models"
fi

say "5/6  Creating the 'boot' command"
BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/boot" <<EOF
#!/usr/bin/env bash
# Added by the BOOT installer. Removes cleanly with: rm $BIN_DIR/boot
exec "$PREFIX/.venv/bin/python" "$PREFIX/agent_core.py" "\$@"
EOF
chmod +x "$BIN_DIR/boot"
note "wrote $BIN_DIR/boot"

case ":$PATH:" in
  *":$BIN_DIR:"*) note "$BIN_DIR is on your PATH" ;;
  *)
    note "$BIN_DIR is NOT on your PATH. Add this line to ~/.bashrc (or ~/.zshrc):"
    note "    export PATH=\"\$HOME/.local/bin:\$PATH\""
    note "or just run it by full path: $BIN_DIR/boot --ui"
    ;;
esac

say "6/6  Verifying the installation"
SETUP_OK=1
( cd "$PREFIX" && "$PREFIX/.venv/bin/python" -c '
import sys
sys.path.insert(0, ".")
import schemas, core.harness, core.ui.app
print("  imports    : ok")
' ) || SETUP_OK=0

if [ "$SETUP_OK" -eq 1 ]; then
  if ( cd "$PREFIX" && "$PREFIX/.venv/bin/python" agent_core.py --backend scripted >/dev/null 2>&1 ); then
    note "self-check  : 4/4 scenarios pass"
  else
    # An install that reports success while its own self-check fails is the
    # exact failure this product exists to refuse. Say it failed, and say how
    # to see why - a buyer should never learn this from a support thread.
    printf '\n'
    fail "the installation is not working: the self-check failed.
  See the error yourself:
      cd $PREFIX && .venv/bin/python agent_core.py --backend scripted

  This is a bug in BOOT, not something you did. Send the output above."
  fi
else
  fail "the installation is not importable. This is a bug in BOOT.
  See the error yourself:
      cd $PREFIX && .venv/bin/python -c 'import core.harness'"
fi

say "Installed"
cat <<EOF
    To start BOOT:

        boot --ui

    It prints a URL with a token. Open that URL. The token is the only way in.

    Your papers:   $PREFIX/papers/
    Your notes:    $PREFIX/notes/
    Your database: $PREFIX/boot-memory.db

    Uninstall:     rm -rf "$PREFIX" "$HOME/.local/bin/boot"

EOF
