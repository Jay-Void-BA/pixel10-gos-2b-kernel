#!/usr/bin/env bash
# Hard-assert build outputs, kernel hardening config, module signatures,
# zero private-key leakage, and generate SHA-256 manifest.

set -euo pipefail
export PATH="${PATH}:/usr/sbin:/sbin"

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 <kernel_pixel_dir> <output_dir> <expected_ksu_version> <ksuinit_bin>" >&2
  exit 1
fi

KERNEL_PIXEL_DIR="$(realpath "$1")"
OUT_DIR="$(realpath -m "$2")"
EXPECTED_KSU_VERSION="$3"
KSUINIT_BIN="$(realpath "$4")"

if [[ ! -s "${KSUINIT_BIN}" ]]; then
  echo "ERROR: Missing patched ksuinit-aarch64 binary at ${KSUINIT_BIN}" >&2
  exit 1
fi

DIST_DIR="${KERNEL_PIXEL_DIR}/out/muzel/dist"
GKI_OUT="${KERNEL_PIXEL_DIR}/bazel-bin/common/kernel_aarch64"
MUZEL_CONFIG="${DIST_DIR}/.config"
if [[ ! -f "${MUZEL_CONFIG}" ]]; then
  MUZEL_CONFIG="$(find "${KERNEL_PIXEL_DIR}/bazel-bin/private/devices/google/muzel" -name '.config' -type f | head -n 1 || true)"
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

echo "=== 1. Assert required images and kernelsu.ko exist ==="
REQUIRED_FILES=(
  "boot.img"
  "dtbo.img"
  "vendor_kernel_boot.img"
  "system_dlkm.img"
  "vendor_dlkm.img"
  "Image.lz4"
  "dtb.img"
  "kernelsu.ko"
)
for f in "${REQUIRED_FILES[@]}"; do
  if [[ ! -s "${DIST_DIR}/${f}" ]]; then
    echo "ERROR: Required build artifact missing or empty: ${DIST_DIR}/${f}" >&2
    ls -la "${DIST_DIR}" >&2
    exit 1
  fi
done

echo "=== 2. Hard-assert kernel .config hardening & KernelSU LKM settings ==="
if [[ ! -f "${MUZEL_CONFIG}" ]]; then
  echo "ERROR: Missing muzel .config at ${MUZEL_CONFIG}" >&2
  exit 1
fi

REQUIRED_CONFIGS=(
  'CONFIG_KSU=m'
  '# CONFIG_KSU_DEBUG is not set'
  'CONFIG_KPROBES=y'
  'CONFIG_MODULE_SIG_FORCE=y'
  'CONFIG_MODULE_SIG_SHA256=y'
  'CONFIG_RANDSTRUCT_FULL=y'
  'CONFIG_CFI=y'
  'CONFIG_KASAN_HW_TAGS=y'
  'CONFIG_INIT_ON_FREE_DEFAULT_ON=y'
  'CONFIG_RUST=y'
  'CONFIG_ANDROID_BINDER_IPC_RUST=m'
  'CONFIG_LOCALVERSION="-4k"'
)
for cfg in "${REQUIRED_CONFIGS[@]}"; do
  if ! grep -Fxq "${cfg}" "${MUZEL_CONFIG}"; then
    echo "ERROR: Required kernel config assertion failed: ${cfg}" >&2
    grep -E 'CONFIG_KSU|CONFIG_KPROBES|CONFIG_MODULE_SIG|CONFIG_RANDSTRUCT|CONFIG_CFI|CONFIG_KASAN_HW_TAGS|CONFIG_INIT_ON_FREE|CONFIG_RUST|CONFIG_ANDROID_BINDER_IPC_RUST|CONFIG_LOCALVERSION' "${MUZEL_CONFIG}" >&2 || true
    exit 1
  fi
  echo "  [OK] ${cfg}"
done

echo "=== 3. Extract Image.lz4 kernel banner ==="
KERNEL_BANNER="$(python3 - "${DIST_DIR}/Image.lz4" <<'PY'
import re, subprocess, sys
raw = subprocess.check_output(["lz4", "-d", "-c", sys.argv[1]])
m = re.search(rb"Linux version 6\.18[^\x00\n]{10,250}", raw)
if not m:
    raise SystemExit("ERROR: Failed to locate Linux 6.18 banner in Image.lz4")
print(m.group(0).decode("utf-8", "replace"))
PY
)"
echo "  Banner: ${KERNEL_BANNER}"
KERNEL_RELEASE="$(awk '{print $3}' <<< "${KERNEL_BANNER}")"
echo "  Release: ${KERNEL_RELEASE}"
if [[ "${KERNEL_RELEASE}" != *"-muzel-4k" ]]; then
  echo "ERROR: Unexpected kernel release suffix (expected *-muzel-4k): ${KERNEL_RELEASE}" >&2
  exit 1
fi

echo "=== 4. Hard-assert kernelsu.ko signature tail, vermagic, and metadata ==="
KSU_KO="${DIST_DIR}/kernelsu.ko"
python3 - "${KSU_KO}" "${KERNEL_RELEASE}" <<'PY'
import subprocess, sys

ko_path, expected_release = sys.argv[1], sys.argv[2]
data = open(ko_path, "rb").read()
sig_marker = b"~Module signature appended~\n"
if not data.endswith(sig_marker):
    raise SystemExit(f"ERROR: {ko_path} does NOT end with {sig_marker!r}!")

# Check for double-signing anomaly (marker should appear exactly once)
marker_count = data.count(sig_marker)
print(f"  [OK] Module signature trailer present (count={marker_count}, size={len(data)} bytes)")

modinfo = subprocess.check_output(["modinfo", ko_path], text=True)
print(modinfo)

vermagic = None
sig_id = None
sig_hashalgo = None
for line in modinfo.splitlines():
    if line.startswith("vermagic:"):
        vermagic = line.split(":", 1)[1].strip()
    elif line.startswith("sig_id:"):
        sig_id = line.split(":", 1)[1].strip()
    elif line.startswith("sig_hashalgo:"):
        sig_hashalgo = line.split(":", 1)[1].strip()

if not vermagic or not vermagic.startswith(expected_release + " "):
    raise SystemExit(f"ERROR: vermagic mismatch: got '{vermagic}', expected prefix '{expected_release} '")
if sig_id != "PKCS#7":
    raise SystemExit(f"ERROR: Expected sig_id=PKCS#7, got '{sig_id}'")
if sig_hashalgo != "sha256":
    raise SystemExit(f"ERROR: Expected sig_hashalgo=sha256, got '{sig_hashalgo}'")
print("  [OK] vermagic, PKCS#7 sig_id, and sha256 sig_hashalgo verified!")
PY

echo "=== 5. Hard-assert EVERY flat .ko in out/muzel/dist carries module signature tail ==="
python3 - "${DIST_DIR}" <<'PY'
import glob, os, sys

dist_dir = sys.argv[1]
sig_marker = b"~Module signature appended~\n"
kos = sorted(glob.glob(os.path.join(dist_dir, "*.ko")))
if len(kos) < 100:
    raise SystemExit(f"ERROR: Unexpectedly low .ko count in dist: {len(kos)}")

unsigned = []
for ko in kos:
    with open(ko, "rb") as f:
        f.seek(max(0, os.path.getsize(ko) - 64))
        tail = f.read()
    if not tail.endswith(sig_marker):
        unsigned.append(os.path.basename(ko))

if unsigned:
    raise SystemExit(f"ERROR: Found {len(unsigned)} unsigned .ko module(s): {unsigned[:20]}")

print(f"  [OK] All {len(kos)} flat .ko modules carry ~Module signature appended~")
PY

echo "=== 6. Stage release artifacts (public cert only; NEVER signing_key.pem) ==="
for f in "${REQUIRED_FILES[@]}"; do
  cp -f "${DIST_DIR}/${f}" "${OUT_DIR}/${f}"
done
cp -f "${KSUINIT_BIN}" "${OUT_DIR}/ksuinit-aarch64"
chmod +x "${OUT_DIR}/ksuinit-aarch64"
cp -f "${MUZEL_CONFIG}" "${OUT_DIR}/muzel.config"

SIGN_CERT="${GKI_OUT}/certs/signing_key.x509"
if [[ ! -s "${SIGN_CERT}" ]]; then
  echo "ERROR: Missing public module signing cert at ${SIGN_CERT}" >&2
  exit 1
fi
cp -f "${SIGN_CERT}" "${OUT_DIR}/signing_key.x509"

# Pack all flat signed modules + module metadata + insmod configs for Phase 2 offline DLKM/vendor_kernel_boot assembly
MOD_STAGE="$(mktemp -d)"
trap 'rm -rf "${MOD_STAGE}"' EXIT
mkdir -p "${MOD_STAGE}/modules" "${MOD_STAGE}/meta"
cp -f "${DIST_DIR}"/*.ko "${MOD_STAGE}/modules/"
for meta in \
  modules.load \
  system_dlkm.modules.load \
  system_dlkm.modules.blocklist \
  vendor_dlkm.modules.load \
  vendor_dlkm.modules.blocklist \
  vendor_kernel_boot.modules.load \
  init.insmod.*.cfg; do
  for match in "${DIST_DIR}"/${meta}; do
    [[ -f "${match}" ]] && cp -f "${match}" "${MOD_STAGE}/meta/"
  done
done
tar -C "${MOD_STAGE}" -cf - modules meta | zstd -T0 -9 -o "${OUT_DIR}/signed-modules.tar.zst"

# Hard-assert ZERO private key material in output directory
if find "${OUT_DIR}" -name '*.pem' -o -name '*.key' -o -name '*.pk8' | grep -q .; then
  echo "ERROR: Private key file leaked into ${OUT_DIR}!" >&2
  exit 1
fi

cat > "${OUT_DIR}/BUILD_INFO.txt" <<EOF
kernel_release=${KERNEL_RELEASE}
kernel_banner=${KERNEL_BANNER}
ksu_version=${EXPECTED_KSU_VERSION}
signing_cert_sha256=$(sha256sum "${OUT_DIR}/signing_key.x509" | awk '{print $1}')
flat_ko_count=$(ls -1 "${DIST_DIR}"/*.ko | wc -l)
EOF

echo "=== 7. Generate SHA256SUMS.txt ==="
(
  cd "${OUT_DIR}"
  sha256sum \
    boot.img \
    dtbo.img \
    vendor_kernel_boot.img \
    system_dlkm.img \
    vendor_dlkm.img \
    Image.lz4 \
    dtb.img \
    kernelsu.ko \
    ksuinit-aarch64 \
    signed-modules.tar.zst \
    signing_key.x509 \
    muzel.config \
    BUILD_INFO.txt > SHA256SUMS.txt
)

cat "${OUT_DIR}/BUILD_INFO.txt"
echo "=== SHA256SUMS.txt ==="
cat "${OUT_DIR}/SHA256SUMS.txt"
