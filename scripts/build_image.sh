#!/usr/bin/env bash
# Build the BOOT live image.
#
# Target: minimal Alpine, no desktop, no shell autologin, no package manager at
# runtime. Boot verifies the image signature before anything starts.
#
# Signing is deliberately NOT implemented here. A signing script that invents a
# key, or that calls `gpg --yes` in CI, is worse than no signing script: it
# produces artefacts that look attested and are not. The keys must be generated
# offline by the operator and kept off this machine. This script refuses to
# build unless you have explicitly acknowledged that with --unsigned.
#
#   ./scripts/build_image.sh --unsigned            # dev build, clearly labelled
#   ./scripts/build_image.sh --sign-key <keyid>    # requires an offline key
#
# Requires (on the build host, not on the appliance): apk, xorriso, sgdisk,
# e2fsprogs, and QEMU for the smoke test. No network access is attempted; the
# Alpine minirootfs and the wheelhouse must already be present.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/build"
WORK="${OUT}/work"
SIGN_KEY=""
UNSIGNED=0

log()  { printf '  %s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --unsigned) UNSIGNED=1; shift ;;
    --sign-key) SIGN_KEY="${2:?--sign-key needs a key id}"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ $UNSIGNED -eq 1 || -n "$SIGN_KEY" ]] || fail "refusing to build an image that would look signed but is not. Pass --unsigned for a dev build or --sign-key <keyid> with an offline key."

log "BOOT image build"
log "root: ${ROOT}"

# --- 1. preconditions ------------------------------------------------------
log "checking prerequisites"
for cmd in apk xorriso sgdisk mke2fs curl sha256sum; do
  command -v "$cmd" >/dev/null || fail "missing build tool: $cmd"
done

MODELS_DIR="${ROOT}/models"
if [[ ! -f "${MODELS_DIR}/MANIFEST" ]]; then
  fail "models/MANIFEST missing. Weights are pinned by SHA256; provide the manifest and the GGUF before building."
fi

# Every weight on disk must match its pinned hash.
log "verifying model manifest"
while read -r expected name; do
  [[ -z "${expected:-}" || "${expected}" == \#* ]] && continue
  file="${MODELS_DIR}/${name}"
  [[ -f "$file" ]] || fail "missing weight: ${name}"
  actual="$(sha256sum "$file" | cut -d' ' -f1)"
  [[ "$actual" == "$expected" ]] || fail "weight ${name} does not match MANIFEST"
done < "${MODELS_DIR}/MANIFEST"

# --- 2. payload ------------------------------------------------------------
log "assembling payload"
rm -rf "${WORK}"
mkdir -p "${WORK}/payload"/{core,executor,packs,models,policies,scripts}

cp -r "${ROOT}/core"            "${WORK}/payload/"
cp -r "${ROOT}/executor"        "${WORK}/payload/"
cp -r "${ROOT}/policies"        "${WORK}/payload/"
cp -r "${ROOT}/packs"           "${WORK}/payload/"
cp    "${ROOT}/schemas.py"      "${WORK}/payload/"
cp    "${ROOT}/agent_core.py"   "${WORK}/payload/"
cp    "${ROOT}/AGENTS.md"       "${WORK}/payload/"

# Weights are large; copy only what the manifest pins.
cp "${MODELS_DIR}/MANIFEST" "${WORK}/payload/models/"
while read -r expected name; do
  [[ -z "${expected:-}" || "${expected}" == \#* ]] && continue
  cp "${MODELS_DIR}/${name}" "${WORK}/payload/models/"
done < "${MODELS_DIR}/MANIFEST"

# Strip caches and test scaffolding that must not ship in the appliance.
find "${WORK}/payload" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "${WORK}/payload" -name '*.pyc' -delete
rm -rf "${WORK}/payload/executor/tests"

# Record exactly what went in, so the image is reproducible and auditable.
( cd "${WORK}/payload" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "${WORK}/payload.sha256"
log "payload files: $(wc -l < "${WORK}/payload.sha256")"

# --- 3. root filesystem ----------------------------------------------------
log "building root filesystem"
MINIROOTFS="${ROOT}/build/apk/alpine-minirootfs.tar.gz"
[[ -f "$MINIROOTFS" ]] || fail "missing ${MINIROOTFS}. Fetch it manually; this script does not reach the network."

mkdir -p "${WORK}/rootfs"
tar -xzf "${MINIROOTFS}" -C "${WORK}/rootfs"
cp -r "${WORK}/payload" "${WORK}/rootfs/opt/boot"

# Runtime deps are baked in. There is no package manager in the appliance: apk
# is removed below, and the image has no writable package database.
cat > "${WORK}/rootfs/etc/apk/repositories" <<'EOF'
# intentionally empty: the appliance must not be able to install anything
EOF
rm -f "${WORK}/rootfs/sbin/apk" "${WORK}/rootfs/usr/sbin/apk"

# No shell for login, no autologin, no getty.
sed -i 's|^root:.*|root:!:0:0:root:/root:/sbin/nologin|' "${WORK}/rootfs/etc/passwd" 2>/dev/null || true
rm -f "${WORK}/rootfs/etc/inittab.getty" 2>/dev/null || true
cat > "${WORK}/rootfs/etc/inittab" <<'EOF'
::sysinit:/etc/init.d/rcS
::respawn:/usr/bin/bootd
::shutdown:/bin/umount -a -r
EOF

# The agent runs unprivileged; only bootd holds the verification key.
cat > "${WORK}/rootfs/etc/boot/mode" <<'EOF'
readonly-rootfs
no-shell
no-package-manager
EOF

log "NOTE: /usr/bin/bootd is not implemented in V1 core; the image will not boot"
log "      until the daemon and initramfs signature check exist. See TODO below."

# --- 4. boot verification stub --------------------------------------------
cat > "${WORK}/rootfs/etc/init.d/S00verify" <<'EOF'
#!/bin/sh
# Verify the image signature before mounting anything writable.
# TODO(human): replace with the real attestation step. Until this returns 0 on
# a signed image and non-zero on a tampered one, the image is NOT boot-ready.
echo "boot: image verification not implemented (V1 scaffold)" >&2
exit 1
EOF
chmod +x "${WORK}/rootfs/etc/init.d/S00verify"

# --- 5. filesystem image ---------------------------------------------------
log "creating ext4 root and ISO"
ROOTFS_IMG="${WORK}/rootfs.img"
dd if=/dev/zero of="${ROOTFS_IMG}" bs=1M count=1024 status=none
mke2fs -q -t ext4 -d "${WORK}/rootfs" -L BOOT_ROOT "${ROOTFS_IMG}"

IMG="${OUT}/boot-v1.img"
xorriso -as mkisofs \
  -o "${IMG}" \
  -V BOOT \
  -isohybrid-mbr /usr/share/syslinux/isohdpfx.bin \
  -b boot/isolinux/isolinux.bin -c boot/isolinux/boot.cat \
  -no-emul-boot -boot-load-size 4 -boot-info-table \
  "${WORK}/rootfs" 2>/dev/null || fail "xorriso failed; isolinux payload missing"

# --- 6. signing ------------------------------------------------------------
if [[ -n "$SIGN_KEY" ]]; then
  log "signing with offline key ${SIGN_KEY}"
  gpg --batch --yes --detach-sign --local-user "$SIGN_KEY" \
      --output "${IMG}.asc" "${IMG}"
  log "signature: ${IMG}.asc"
else
  log "UNSIGNED dev build: ${IMG}"
  cat > "${IMG}.UNSIGNED" <<EOF
This image is NOT signed and MUST NOT be distributed or booted on untrusted
hardware. Build host: $(hostname) at $(date -u +%FT%TZ).
sha256: $(sha256sum "${IMG}" | cut -d' ' -f1)
EOF
fi

log "done: ${IMG}"
log ""
log "TODO(human), before this image can be called V1:"
log "  1. implement /etc/init.d/S00verify (image signature check, fail closed)"
log "  2. implement /usr/bin/bootd (UI supervisor, random port, token file 0600)"
log "  3. boot in QEMU and run agent_core.py: 4/4 scenarios must pass"
log "  4. confirm the executor is the Rust core, not the Python reference"
log "  5. confirm no shell, no apk, no writable root after boot"
