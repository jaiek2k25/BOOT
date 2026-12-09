#!/usr/bin/env bash
# Build the BOOT payload: a signed, verifiable appliance tree.
#
# What this produces:
#   build/payload/           installable tree, attested (manifest + signature)
#   build/boot-v1.img        ext4 image of it, for the HDD / USB
#   build/README-INSTALL.md  what still has to happen on real hardware
#
# What this deliberately does NOT do:
#   * fetch anything. No network, ever. Missing tools are an error, not a download.
#   * generate a signing key. Keys are made offline; a build that invents one
#     produces an attestation nobody can verify.
#   * claim the result is bootable on bare metal. The payload is real and
#     independently verifiable; the initramfs and kernel are the operator's.
#
#   ./scripts/build_image.sh --key ~/boot-signing.key
#   ./scripts/build_image.sh --keys-dir build/keys     # dev only, clearly labelled
#
# Exit codes: 0 built, 2 precondition failed, 3 attestation failed.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/build"
PAYLOAD="${OUT}/payload"
STAGE="${OUT}/work"
KEY=""
KEYS_DIR=""
ALLOW_UNSIGNED=0
VERIFY_CONTENT=1

log()  { printf '  %s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key)          KEY="${2:?--key needs a path}"; shift 2 ;;
    --keys-dir)     KEYS_DIR="${2:?--keys-dir needs a path}"; shift 2 ;;
    --fast)         VERIFY_CONTENT=0; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    -h|--help)      sed -n '2,26p' "$0"; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

PY="${ROOT}/.venv/bin/python"
[[ -x "$PY" ]] || PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || fail "no python3 available"

step "preconditions"

# Signing material. There is no default: an unsigned image is only built when
# explicitly asked for, and it says so in the artifact.
if [[ -z "$KEY" && -n "$KEYS_DIR" ]]; then
  KEY="${KEYS_DIR}/boot-signing.key"
fi
if [[ -z "$KEY" && $ALLOW_UNSIGNED -eq 0 ]]; then
  fail "no signing key. Pass --key <path>, or --keys-dir for a dev keypair, or --allow-unsigned."
fi
if [[ -n "$KEY" && ! -f "$KEY" ]]; then
  if [[ -n "$KEYS_DIR" ]]; then
    log "no key at ${KEY}; generating a DEV keypair in ${KEYS_DIR}"
    mkdir -p "$KEYS_DIR"
    "$PY" "${ROOT}/scripts/sign_image.py" --keygen --key "$KEY"
    chmod 700 "$KEYS_DIR"
    echo "DEV-ONLY KEYPAIR. Never use these keys for a distributed image." > "${KEYS_DIR}/WARNING"
  else
    fail "signing key ${KEY} not found. Generate one offline with: scripts/sign_image.py --keygen --key <path>"
  fi
fi

# Weights must be pinned and present, or the image would ship a model it cannot load.
MODELS="${ROOT}/models"
if ! compgen -G "${MODELS}/*.gguf" > /dev/null; then
  log "no .gguf in models/: building without weights (UI-only appliance)"
  log "the image will refuse to serve model output, by design"
  WITH_WEIGHTS=0
else
  log "pinning weights (content verified: ${VERIFY_CONTENT})"
  ( cd "$ROOT" && BOOT_VERIFY_CONTENT="$VERIFY_CONTENT" "$PY" - <<'PYEOF'
import os
import sys
from core.models import ManifestError, WeightIntegrityError, verify_weights

try:
    paths = verify_weights("models", verify_content=os.environ["BOOT_VERIFY_CONTENT"] == "1")
except (WeightIntegrityError, ManifestError) as exc:
    print(f"  {exc}", file=sys.stderr)
    raise SystemExit(1)
for p in paths:
    print(f"  verified {p.name}")
PYEOF
  ) || fail "weight manifest does not match the files on disk"
  WITH_WEIGHTS=1
fi

available() { command -v "$1" >/dev/null 2>&1; }
for tool in sha256sum tar; do
  available "$tool" || fail "missing required tool: $tool"
done
IMAGE_TOOLS=1
for tool in mke2fs truncate; do
  available "$tool" || IMAGE_TOOLS=0
done

step "staging payload"
rm -rf "$STAGE" "$PAYLOAD"
mkdir -p "$STAGE"
mkdir -p "$PAYLOAD"

copy_tree() {  # copy_tree <src> <dest>
  local src="$1" dest="$2"
  [[ -e "$src" ]] || fail "missing ${src#"$ROOT"/}"
  mkdir -p "$dest"
  cp -R "$src/." "$dest/"
}

copy_tree "${ROOT}/core"      "${PAYLOAD}/core"
copy_tree "${ROOT}/executor"  "${PAYLOAD}/executor"
copy_tree "${ROOT}/policies"  "${PAYLOAD}/policies"
copy_tree "${ROOT}/packs"     "${PAYLOAD}/packs"
copy_tree "${ROOT}/scripts"   "${PAYLOAD}/scripts"
mkdir -p "${PAYLOAD}/models"

for f in schemas.py agent_core.py AGENTS.md README.md pyproject.toml; do
  [[ -f "${ROOT}/${f}" ]] || fail "missing ${f}"
  cp "${ROOT}/${f}" "${PAYLOAD}/${f}"
done

if [[ $WITH_WEIGHTS -eq 1 ]]; then
  cp "${MODELS}/MANIFEST" "${PAYLOAD}/models/"
  while read -r digest name rest; do
    [[ -z "${digest:-}" || "${digest}" == \#* ]] && continue
    cp "${MODELS}/${name}" "${PAYLOAD}/models/"
  done < "${MODELS}/MANIFEST"
fi

step "pruning the appliance payload"
# Tests, caches and dev scaffolding do not belong on the appliance. The security
# code stays: it is the thing being attested and run.
rm -rf "${PAYLOAD}/core/ui/__pycache__"
find "$PAYLOAD" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
find "$PAYLOAD" -name '*.pyc' -delete
rm -rf "${PAYLOAD}/executor/target" "${PAYLOAD}/executor/pybind/target"

log "payload files: $(find "$PAYLOAD" -type f | wc -l)"
log "payload size : $(du -sh "$PAYLOAD" | cut -f1)"

step "attesting payload"
if [[ -n "$KEY" ]]; then
  "$PY" "${ROOT}/scripts/sign_image.py" \
      --root "$PAYLOAD" --key "$KEY" \
      --created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    || { echo "attestation failed" >&2; exit 3; }

  PUBLIC="${KEY%.key}.pub"
  [[ -f "$PUBLIC" ]] || fail "expected public key at ${PUBLIC}"
  step "self-verifying the signed payload"
  "$PY" "${ROOT}/scripts/sign_image.py" --root "$PAYLOAD" --check --public-key "$PUBLIC" \
    || { echo "the payload we just signed does not verify" >&2; exit 3; }
  cp "$PUBLIC" "${OUT}/boot.pub"
  log "public key: ${OUT}/boot.pub"
else
  log "UNSIGNED build requested: no attestation written"
  {
    echo "THIS PAYLOAD IS UNSIGNED."
    echo "It is for development only. bootd will refuse to start on it without"
    echo "--skip-attestation, which is itself a development-only flag."
    echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "${PAYLOAD}/UNSIGNED"
fi

step "imaging"
if [[ $IMAGE_TOOLS -eq 1 ]]; then
  SIZE_MB=$(( $(du -sm "$PAYLOAD" | cut -f1) + 192 ))
  IMG="${OUT}/boot-v1.img"
  rm -f "$IMG"
  truncate -s "${SIZE_MB}M" "$IMG"
  mke2fs -q -t ext4 -d "$PAYLOAD" -L BOOT_PAYLOAD "$IMG"
  log "image: ${IMG} (${SIZE_MB} MB)"
  IMG_SHA="$(sha256sum "$IMG" | cut -d' ' -f1)"
  log "sha256: ${IMG_SHA}"
  if [[ -n "$KEY" ]]; then
    # Signature over the image bytes as well as the payload manifest: one covers
    # the tree, the other covers the container that ships it.
    "$PY" - "$IMG" "$KEY" <<'PYEOF'
import sys
sys.path.insert(0, ".")
from pathlib import Path
from core import attest
Ed25519PrivateKey, _, _ = attest._crypto()
seed = Path(sys.argv[2]).read_bytes()
img = Path(sys.argv[1])
sig = Ed25519PrivateKey.from_private_bytes(seed).sign(img.read_bytes())
img.with_suffix(img.suffix + ".sig").write_bytes(sig)
print(f"  image signature: {img.name}.sig")
PYEOF
  fi
else
  log "mke2fs/truncate unavailable: payload only, no .img"
  log "install build/payload/ directly, or install e2fsprogs and re-run"
  IMG_SHA="(none)"
fi

step "install notes"
cat > "${OUT}/README-INSTALL.md" <<EOF
# BOOT V1 image — install notes

Built $(date -u +%Y-%m-%dT%H:%M:%SZ)
Payload files: $(find "$PAYLOAD" -type f | wc -l)
Image sha256: ${IMG_SHA}

## What is done

- Payload tree is attested: every file's SHA-256 is in image-manifest.json,
  signed with Ed25519. Editing any file, adding an unlisted file, or removing a
  required file fails verification.
- boot_verify.py exits non-zero on any of those cases. bootd will not start.
- bootd binds 127.0.0.1 on a random port, writes a 0600 token file, and holds no
  shell.

## What you must still do on real hardware

1. Build an initramfs containing:
     - the boot_verify.py from this payload (or a copy of scripts/boot_verify.py)
     - core/attest.py
     - boot.pub
   These must live OUTSIDE the payload: a verifier inside the tree it verifies
   can be replaced along with everything else. S00verify warns loudly if it has
   to fall back to the payload copy.
2. Set BOOT_VERIFIER and BOOT_PUBKEY in the init to point at the initramfs copies.
3. Provide a kernel and init that mount this payload read-only and run
   /etc/init.d/S00verify before anything writable exists.
4. Confirm: no shell, no apk, no writable root, and that
   \`python scripts/boot_verify.py\` exits 1 on a one-byte change.

## Verify this image yourself

    python scripts/sign_image.py --root build/payload --check --public-key build/boot.pub

## Known limits

- No shell or package manager is baked in, but the rootfs is the operator's:
  this script produces the payload, not the whole OS.
- Weights are attested as files. Whether a given GGUF produces good output is a
  model-quality question that no signature answers.
EOF
log "wrote ${OUT}/README-INSTALL.md"

step "done"
log "payload : ${PAYLOAD}"
log "manifest: ${PAYLOAD}/image-manifest.json"
[[ -n "$KEY" ]] && log "signed  : ${KEY%.key}.pub"
exit 0
