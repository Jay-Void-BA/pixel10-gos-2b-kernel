#!/usr/bin/env bash
# Zero-compile offline Phase 2 assembly, dual-OTA signing, and anti-brick audit
# for Google Pixel 10 (frankel / muzel) GrapheneOS Android 17 + Plan 2B (CONFIG_KSU=m).
#
# Security & Anti-Brick Guarantees:
# - ZERO private keys or passphrases stored in this script; avbroot prompts
#   interactively on /dev/tty for avb.key and ota.key passphrases.
# - Portable across macOS (ARM64/x86_64) and Linux.
# - Verifies official GrapheneOS OTA (when official public keys are provided),
#   pre-device == frankel, CI SHA256SUMS.txt, optional GitHub provenance attestations,
#   exact version match (or explicit --allow-userland-only-reuse), dtbo determinism,
#   Image.lz4 embedded signing_key.x509 DER, single RANDSTRUCT vermagic across all
#   modules, zero compressed .ko.* or missing ramdisk modules, dep_diffs == 0,
#   --force-feature adb_root=0 kernel lock, init.real == original /init, dynamic
#   Boot Header v4 os_version preservation, and dynamic rollback_index/flags/
#   descriptor parity across single-root vbmeta and all AVB partitions.
# - Always generates BOTH the Daily Root OTA and a same-key Pure Stock-Kernel
#   Rootless Emergency Rescue OTA (--rootless) unless --no-rescue is specified.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: offline_patch_ota.sh [options]

Required:
  --ota-in <path>             Official GrapheneOS frankel-ota_update-<VER>.zip
  --ci-dir <dir>              Downloaded CI Release directory (with SHA256SUMS.txt & BUILD_INFO.txt)
  --out-dir <dir>             Output directory for signed Root & Rescue OTAs
  --key-avb <path>            Local offline avb.key (private; passphrase prompted by avbroot)
  --pkmd-avb <path>           Local avb_pkmd.bin (1032-byte RSA-4096 AVB public key)
  --key-ota <path>            Local offline ota.key (private; passphrase prompted by avbroot)
  --cert-ota <path>           Local ota.crt (X.509 OTA signing certificate)

Optional:
  --avbroot <path>            Path to avbroot binary (default: avbroot in PATH)
  --afsr <path>               Path to afsr binary (default: afsr in PATH)
  --ksud <path>               Path to ksud binary (default: ksud in PATH)
  --official-ota-cert <path>  Pinned official GrapheneOS frankel OTA cert (enables official OTA verify)
  --official-avb-pkmd <path>  Pinned official GrapheneOS frankel AVB pkmd (3f7415ea...)
  --expected-pkmd-sha256 <h>  Optional 64-hex SHA-256 assertion on your --pkmd-avb
  --verify-attestation        Verify CI artifact provenance via `gh attestation verify`
  --repo <owner/name>         GitHub repo for attestation verify (default: Jay-Void-BA/pixel10-gos-2b-kernel)
  --allow-userland-only-reuse Permit reusing a prior CI build ONLY when OTA kernel/dtbo match
  --no-rescue                 Skip generating the same-key stock-kernel rescue OTA (not recommended)
  --tmp-dir <dir>             Temporary working directory root (default: <out-dir>/.phase2_tmp)
  -h, --help                  Show this help
EOF
}

OTA_IN=""
CI_DIR=""
OUT_DIR=""
KEY_AVB=""
PKMD_AVB=""
KEY_OTA=""
CERT_OTA=""
AVBROOT_BIN="avbroot"
AFSR_BIN="afsr"
KSUD_BIN="ksud"
OFFICIAL_OTA_CERT=""
OFFICIAL_AVB_PKMD=""
EXPECTED_PKMD_SHA256=""
VERIFY_ATTESTATION=0
ATTEST_REPO="Jay-Void-BA/pixel10-gos-2b-kernel"
ALLOW_USERLAND_REUSE=0
BUILD_RESCUE=1
TMP_ROOT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ota-in) OTA_IN="$2"; shift 2 ;;
    --ci-dir) CI_DIR="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --key-avb) KEY_AVB="$2"; shift 2 ;;
    --pkmd-avb) PKMD_AVB="$2"; shift 2 ;;
    --key-ota) KEY_OTA="$2"; shift 2 ;;
    --cert-ota) CERT_OTA="$2"; shift 2 ;;
    --avbroot) AVBROOT_BIN="$2"; shift 2 ;;
    --afsr) AFSR_BIN="$2"; shift 2 ;;
    --ksud) KSUD_BIN="$2"; shift 2 ;;
    --official-ota-cert) OFFICIAL_OTA_CERT="$2"; shift 2 ;;
    --official-avb-pkmd) OFFICIAL_AVB_PKMD="$2"; shift 2 ;;
    --expected-pkmd-sha256) EXPECTED_PKMD_SHA256="$2"; shift 2 ;;
    --verify-attestation) VERIFY_ATTESTATION=1; shift ;;
    --repo) ATTEST_REPO="$2"; shift 2 ;;
    --allow-userland-only-reuse) ALLOW_USERLAND_REUSE=1; shift ;;
    --no-rescue) BUILD_RESCUE=0; shift ;;
    --tmp-dir) TMP_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

for req_var in OTA_IN CI_DIR OUT_DIR KEY_AVB PKMD_AVB KEY_OTA CERT_OTA; do
  if [[ -z "${!req_var}" ]]; then
    echo "ERROR: Missing required option for ${req_var}" >&2
    usage >&2
    exit 1
  fi
done

for tool in "${AVBROOT_BIN}" "${AFSR_BIN}" "${KSUD_BIN}" python3 lz4 zstd tar; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: Required tool not found: ${tool}" >&2
    exit 1
  fi
done

for f in "${OTA_IN}" "${KEY_AVB}" "${PKMD_AVB}" "${KEY_OTA}" "${CERT_OTA}"; do
  if [[ ! -f "${f}" ]]; then
    echo "ERROR: Required file not found: ${f}" >&2
    exit 1
  fi
done
if [[ ! -d "${CI_DIR}" ]]; then
  echo "ERROR: CI directory not found: ${CI_DIR}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
if [[ -z "${TMP_ROOT}" ]]; then
  TMP_ROOT="${OUT_DIR}/.phase2_tmp"
fi
mkdir -p "${TMP_ROOT}"
WORK="$(mktemp -d "${TMP_ROOT}/work.XXXXXX")"
cleanup() {
  rm -rf "${WORK}"
}
trap cleanup EXIT

echo "=== [1/8] Pre-flight disk space, key, CI SHA-256 & provenance checks ==="

python3 - "${OUT_DIR}" "${PKMD_AVB}" "${EXPECTED_PKMD_SHA256}" "${CI_DIR}" <<'PY'
import hashlib, os, shutil, sys

out_dir, pkmd_path, expected_pkmd, ci_dir = sys.argv[1:5]

# Disk free space >= 32 GiB
free_gib = shutil.disk_usage(out_dir).free // (1024 ** 3)
if free_gib < 32:
    raise SystemExit(f"ERROR: Free disk space ({free_gib} GiB) is below 32 GiB safety threshold!")
print(f"  [OK] Free disk space: {free_gib} GiB (>= 32 GiB)")

# Verify avb_pkmd.bin is 1032-byte RSA-4096
pkmd = open(pkmd_path, "rb").read()
if len(pkmd) != 1032:
    raise SystemExit(f"ERROR: avb_pkmd.bin must be 1032 bytes (RSA-4096), got {len(pkmd)}")
pkmd_sha = hashlib.sha256(pkmd).hexdigest()
if expected_pkmd and pkmd_sha != expected_pkmd.lower():
    raise SystemExit(f"ERROR: avb_pkmd.bin SHA-256 mismatch! expected={expected_pkmd} actual={pkmd_sha}")
print(f"  [OK] avb_pkmd.bin verified (1032 B RSA-4096, sha256={pkmd_sha[:16]}...)")

# Verify CI SHA256SUMS.txt
sums_path = os.path.join(ci_dir, "SHA256SUMS.txt")
if not os.path.isfile(sums_path):
    raise SystemExit(f"ERROR: Missing {sums_path}")
checked = 0
for line in open(sums_path, encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    want_hex, rel_name = line.split(None, 1)
    rel_name = rel_name.lstrip("*")
    fp = os.path.join(ci_dir, rel_name)
    if not os.path.isfile(fp):
        raise SystemExit(f"ERROR: Missing CI artifact listed in SHA256SUMS.txt: {rel_name}")
    h = hashlib.sha256()
    with open(fp, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != want_hex.lower():
        raise SystemExit(f"ERROR: SHA-256 mismatch on CI artifact {rel_name}!")
    checked += 1
print(f"  [OK] Verified {checked} CI artifacts against SHA256SUMS.txt")
PY

if [[ "${VERIFY_ATTESTATION}" -eq 1 ]]; then
  if ! command -v gh >/dev/null 2>&1; then
    echo "ERROR: --verify-attestation requested but gh CLI not found" >&2
    exit 1
  fi
  echo "  Verifying GitHub build provenance attestations..."
  SIGNER_WF="${ATTEST_REPO}/.github/workflows/build-muzel-ksu.yml"
  for asset in Image.lz4 dtb.img dtbo.img kernelsu.ko ksuinit-aarch64 signed-modules.tar.zst; do
    gh attestation verify "${CI_DIR}/${asset}" \
      --repo "${ATTEST_REPO}" \
      --signer-workflow "${SIGNER_WF}" \
      --deny-self-hosted-runners >/dev/null
    echo "  [OK] Attestation verified: ${asset}"
  done
fi

if [[ -n "${OFFICIAL_OTA_CERT}" || -n "${OFFICIAL_AVB_PKMD}" ]]; then
  if [[ -z "${OFFICIAL_OTA_CERT}" || -z "${OFFICIAL_AVB_PKMD}" ]]; then
    echo "ERROR: Provide BOTH --official-ota-cert and --official-avb-pkmd together" >&2
    exit 1
  fi
  echo "  Verifying official GrapheneOS frankel OTA cryptographic signature..."
  "${AVBROOT_BIN}" ota verify \
    --input "${OTA_IN}" \
    --cert-ota "${OFFICIAL_OTA_CERT}" \
    --public-key-avb "${OFFICIAL_AVB_PKMD}" \
    --fail-if-missing
  echo "  [OK] Official GrapheneOS OTA cryptographically verified!"
fi

echo "=== [2/8] Verify OTA device=frankel, version alignment & CI Image.lz4/cert homogeneity ==="
OTA_VER="$(python3 - "${OTA_IN}" "${CI_DIR}" "${ALLOW_USERLAND_REUSE}" <<'PY'
import os, re, subprocess, sys, zipfile

ota_in, ci_dir, allow_reuse = sys.argv[1], sys.argv[2], sys.argv[3] == "1"

# Parse official OTA metadata
with zipfile.ZipFile(ota_in) as zf:
    meta_txt = zf.read("META-INF/com/android/metadata").decode("utf-8", "replace")
meta = {}
for line in meta_txt.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        meta[k.strip()] = v.strip()

pre_dev = meta.get("pre-device", "")
ota_ver = meta.get("post-build-incremental", "")
if pre_dev != "frankel":
    raise SystemExit(f"ERROR: Wrong device OTA! Expected pre-device=frankel, got {pre_dev!r}")
if not re.match(r"^[0-9]{10}$", ota_ver):
    raise SystemExit(f"ERROR: Unexpected OTA post-build-incremental: {ota_ver!r}")

# Parse CI BUILD_INFO.txt
bi = {}
bi_path = os.path.join(ci_dir, "BUILD_INFO.txt")
if not os.path.isfile(bi_path):
    raise SystemExit(f"ERROR: Missing {bi_path}")
for line in open(bi_path, encoding="utf-8"):
    if "=" in line:
        k, v = line.split("=", 1)
        bi[k.strip()] = v.strip()

ci_stable = bi.get("frankel_stable", "")
if ci_stable and ci_stable != "unknown":
    if ota_ver != ci_stable:
        if not allow_reuse:
            raise SystemExit(
                f"ERROR: Version mismatch! Official OTA={ota_ver}, CI BUILD_INFO frankel_stable={ci_stable}. "
                "Refusing cross-version mix! (Only pass --allow-userland-only-reuse for verified "
                "userland-only updates where laguna-kernels_6.18 is unchanged.)"
            )
        if int(ota_ver) < int(ci_stable):
            raise SystemExit(f"ERROR: Refusing downgrade reuse: OTA {ota_ver} < CI {ci_stable}!")
        print(
            f"  [WARN] Userland-only reuse mode enabled: OTA={ota_ver}, CI={ci_stable} "
            "(strict dtbo + kernel release + module parity still enforced!)",
            file=sys.stderr,
        )
    else:
        print(f"  [OK] Exact version match: frankel OTA={ota_ver} == CI frankel_stable={ci_stable}", file=sys.stderr)
else:
    print(f"  [WARN] CI BUILD_INFO.txt has no frankel_stable field; relying on dtbo + kernel release checks", file=sys.stderr)

# Zero-trust offline check: signing_key.x509 DER literally embedded inside Image.lz4
cert_der = open(os.path.join(ci_dir, "signing_key.x509"), "rb").read()
img_raw = subprocess.check_output(["lz4", "-d", "-c", os.path.join(ci_dir, "Image.lz4")])
if img_raw.count(cert_der) != 1:
    raise SystemExit("ERROR: CI signing_key.x509 DER not found once inside CI Image.lz4!")
print("  [OK] Pre-device=frankel & CI Image.lz4 embeds signing_key.x509 DER (count=1)", file=sys.stderr)
print(ota_ver)
PY
)"

mkdir -p "${WORK}/orig" "${WORK}/ci_mods" "${WORK}/staged"
zstd -d -c "${CI_DIR}/signed-modules.tar.zst" | tar -C "${WORK}/ci_mods" -xf -

echo "=== [3/8] Extract official partitions & verify kernel/dtbo parity ==="
"${AVBROOT_BIN}" ota extract --log-level warn \
  --input "${OTA_IN}" \
  --directory "${WORK}/orig" \
  -p vbmeta -p boot -p dtbo -p init_boot -p vendor_kernel_boot -p system_dlkm -p vendor_dlkm

# Assemble boot.img & verify stock boot.img kernel release matches CI kernel_release (minus -dirty)
mkdir -p "${WORK}/boot/b"
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/boot.img" \
  --output-info "${WORK}/boot/avb.toml" \
  --output-raw "${WORK}/boot/raw_orig.img" -q
(
  cd "${WORK}/boot/b"
  "${AVBROOT_BIN}" boot unpack -i ../raw_orig.img -q
)

# Unpack official dtbo.img raw & assert bit-for-bit equality with CI dtbo.img (catches vendor driver drift!)
mkdir -p "${WORK}/dtbo"
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/dtbo.img" \
  --output-info "${WORK}/dtbo/avb.toml" \
  --output-raw "${WORK}/dtbo/raw_orig.img" -q

python3 - "${WORK}/boot/b/kernel.img" "${WORK}/dtbo/raw_orig.img" "${CI_DIR}" <<'PY'
import hashlib, os, re, subprocess, sys

orig_k, orig_dtbo, ci_dir = sys.argv[1:4]

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# 1. Compare stock kernel release vs CI kernel_release (stripping -dirty)
orig_raw = subprocess.check_output(["lz4", "-d", "-c", orig_k])
ci_raw = subprocess.check_output(["lz4", "-d", "-c", os.path.join(ci_dir, "Image.lz4")])
m_orig = re.search(rb"Linux version (6\.18[^\s\x00]+)", orig_raw)
m_ci = re.search(rb"Linux version (6\.18[^\s\x00]+)", ci_raw)
if not m_orig or not m_ci:
    raise SystemExit("ERROR: Could not extract Linux 6.18 release string from official or CI Image.lz4")
orig_rel = m_orig.group(1).decode("utf-8", "replace")
ci_rel = m_ci.group(1).decode("utf-8", "replace")
if ci_rel.replace("-dirty", "") != orig_rel:
    raise SystemExit(f"ERROR: Kernel release mismatch! official={orig_rel} vs ci={ci_rel}")
print(f"  [OK] Kernel release base match: official={orig_rel} <-> ci={ci_rel}")

# 2. Compare official raw dtbo.img vs CI dtbo.img (catches vendor-module-only updates like 2026113000 vs 2026120400!)
h_orig_dtbo = sha256_file(orig_dtbo)
h_ci_dtbo = sha256_file(os.path.join(ci_dir, "dtbo.img"))
if h_orig_dtbo != h_ci_dtbo:
    raise SystemExit(
        f"ERROR: Official dtbo.img ({h_orig_dtbo[:16]}...) != CI dtbo.img ({h_ci_dtbo[:16]}...)! "
        "This indicates kernel/device-tree mismatch between OTA and CI artifacts."
    )
print(f"  [OK] dtbo.img bit-for-bit match with official OTA ({h_orig_dtbo[:16]}...)")
PY

cp -f "${CI_DIR}/Image.lz4" "${WORK}/boot/b/kernel.img"
(
  cd "${WORK}/boot/b"
  "${AVBROOT_BIN}" boot pack -o ../raw_new.img -q
)
"${AVBROOT_BIN}" avb pack \
  --input-info "${WORK}/boot/avb.toml" \
  --input-raw "${WORK}/boot/raw_new.img" \
  -o "${WORK}/staged/boot.img" -q

"${AVBROOT_BIN}" avb pack \
  --input-info "${WORK}/dtbo/avb.toml" \
  --input-raw "${CI_DIR}/dtbo.img" \
  -o "${WORK}/staged/dtbo.img" -q
echo "  [OK] Staged boot.img & dtbo.img"

echo "=== [4/8] Assemble vendor_kernel_boot, system_dlkm & vendor_dlkm (Fail-Closed module parity) ==="
mkdir -p "${WORK}/vkb/b"
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/vendor_kernel_boot.img" \
  --output-info "${WORK}/vkb/avb.toml" \
  --output-raw "${WORK}/vkb/raw_orig.img" -q
(
  cd "${WORK}/vkb/b"
  "${AVBROOT_BIN}" boot unpack -i ../raw_orig.img -q
  cp -f "${CI_DIR}/dtb.img" ./dtb.img
)

# Handle all ramdisk.img.* (fail-closed if unexpected count or compressed .ko.*)
RAMDISKS=()
while IFS= read -r rd; do
  RAMDISKS+=("${rd}")
done < <(find "${WORK}/vkb/b" -maxdepth 1 -name 'ramdisk.img.*' | sort)
if [[ "${#RAMDISKS[@]}" -eq 0 ]]; then
  echo "ERROR: No ramdisk.img.* found in vendor_kernel_boot.img!" >&2
  exit 1
fi

VERMAGIC_LOG="${WORK}/swapped_vermagics.txt"
: > "${VERMAGIC_LOG}"

swap_modules_in_tree() {
  local tree_dir="$1"
  local label="$2"
  python3 - "${tree_dir}" "${WORK}/ci_mods/modules" "${label}" "${VERMAGIC_LOG}" <<'PY'
import glob, os, re, shutil, sys

tree_dir, ci_dir, label, vm_log = sys.argv[1:5]
sig_magic = b"~Module signature appended~\n"

# Fail-Closed if official OTA switched to compressed .ko modules
compressed = []
for ext in ("*.ko.gz", "*.ko.zst", "*.ko.lz4", "*.ko.xz"):
    compressed.extend(glob.glob(os.path.join(tree_dir, "**", ext), recursive=True))
if compressed:
    raise SystemExit(f"ERROR: Unsupported compressed modules detected in {label}: {compressed[:5]}")

def get_modinfo_field(data, key):
    m = re.search(rb"\x00" + key + rb"=([^\x00]*)\x00", data)
    return m.group(1).decode("utf-8", "replace") if m else ""

targets = sorted(glob.glob(os.path.join(tree_dir, "**", "*.ko"), recursive=True))
if not targets:
    raise SystemExit(f"ERROR: Zero .ko modules found in {label}!")

dep_diffs = []
vms = set()
for dst in targets:
    name = os.path.basename(dst)
    if name == "kernelsu.ko":
        raise SystemExit(f"ERROR: kernelsu.ko must NEVER be present in {label}!")
    src = os.path.join(ci_dir, name)
    if not os.path.isfile(src):
        raise SystemExit(f"ERROR: Missing CI signed module '{name}' required by official {label}!")
    src_data = open(src, "rb").read()
    if not src_data.startswith(b"\x7fELF") or not src_data.endswith(sig_magic):
        raise SystemExit(f"ERROR: CI module '{name}' is not a signed ELF module!")
    dst_data = open(dst, "rb").read()
    d_old = get_modinfo_field(dst_data, b"depends")
    d_new = get_modinfo_field(src_data, b"depends")
    if d_old != d_new:
        dep_diffs.append((name, d_old, d_new))
    vm = get_modinfo_field(src_data, b"vermagic")
    if not vm or "RANDSTRUCT_" not in vm:
        raise SystemExit(f"ERROR: CI module '{name}' missing valid RANDSTRUCT vermagic: {vm!r}")
    vms.add(vm)
    shutil.copyfile(src, dst)

if dep_diffs:
    for item in dep_diffs[:10]:
        print(f"  [FAIL] DEP_DIFF in {label}: {item}", file=sys.stderr)
    raise SystemExit(
        f"ERROR: {len(dep_diffs)} module depends= mismatch(es) in {label}! "
        "Official modules.dep would be out of sync; refusing to pack."
    )

with open(vm_log, "a", encoding="utf-8") as fh:
    for vm in sorted(vms):
        fh.write(vm + "\n")
print(f"  [OK] {label}: swapped {len(targets)} signed .ko (dep_diffs=0)")
PY
}

rd_idx=0
for rd in "${RAMDISKS[@]}"; do
  mkdir -p "${WORK}/vkb/rd_${rd_idx}"
  "${AVBROOT_BIN}" cpio unpack \
    -i "${rd}" \
    --output-info "${WORK}/vkb/rd_${rd_idx}/cpio.toml" \
    --output-tree "${WORK}/vkb/rd_${rd_idx}/tree" -q
  if find "${WORK}/vkb/rd_${rd_idx}/tree" -name '*.ko*' | grep -q .; then
    swap_modules_in_tree "${WORK}/vkb/rd_${rd_idx}/tree" "vendor_kernel_boot[ramdisk.${rd_idx}]"
    "${AVBROOT_BIN}" cpio pack \
      --input-info "${WORK}/vkb/rd_${rd_idx}/cpio.toml" \
      --input-tree "${WORK}/vkb/rd_${rd_idx}/tree" \
      -o "${rd}" -q
  fi
  rd_idx=$((rd_idx + 1))
done

(
  cd "${WORK}/vkb/b"
  "${AVBROOT_BIN}" boot pack -o ../raw_new.img -q
)
"${AVBROOT_BIN}" avb pack \
  --input-info "${WORK}/vkb/avb.toml" \
  --input-raw "${WORK}/vkb/raw_new.img" \
  -o "${WORK}/staged/vendor_kernel_boot.img" -q

for part in system_dlkm vendor_dlkm; do
  mkdir -p "${WORK}/${part}"
  "${AVBROOT_BIN}" avb unpack \
    -i "${WORK}/orig/${part}.img" \
    --output-info "${WORK}/${part}/avb.toml" \
    --output-raw "${WORK}/${part}/raw_orig.img" -q
  "${AFSR_BIN}" unpack \
    -i "${WORK}/${part}/raw_orig.img" \
    --output-metadata "${WORK}/${part}/fs.toml" \
    --output-tree "${WORK}/${part}/fs_tree"
  swap_modules_in_tree "${WORK}/${part}/fs_tree" "${part}"
  "${AFSR_BIN}" pack \
    --input-metadata "${WORK}/${part}/fs.toml" \
    --input-tree "${WORK}/${part}/fs_tree" \
    -o "${WORK}/${part}/raw_new.img"
  "${AVBROOT_BIN}" avb pack \
    --recompute-size \
    --input-info "${WORK}/${part}/avb.toml" \
    --input-raw "${WORK}/${part}/raw_new.img" \
    -o "${WORK}/staged/${part}.img" -q
done

echo "=== [5/8] Patch init_boot.img (--force-feature adb_root=0) & audit bit-for-bit ==="
mkdir -p "${WORK}/init_boot/orig_b" "${WORK}/init_boot/new_b"
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/init_boot.img" \
  --output-info "${WORK}/init_boot/avb.toml" \
  --output-raw "${WORK}/init_boot/raw_orig.img" -q
(
  cd "${WORK}/init_boot/orig_b"
  "${AVBROOT_BIN}" boot unpack -i ../raw_orig.img -q
)
"${AVBROOT_BIN}" cpio unpack \
  -i "${WORK}/init_boot/orig_b/ramdisk.img.0" \
  --output-info "${WORK}/init_boot/orig_cpio.toml" \
  --output-tree "${WORK}/init_boot/orig_tree" -q

"${KSUD_BIN}" boot-patch \
  --boot "${WORK}/init_boot/raw_orig.img" \
  --module "${CI_DIR}/kernelsu.ko" \
  --init "${CI_DIR}/ksuinit-aarch64" \
  --arch aarch64 \
  --force-feature adb_root=0 \
  --out "${WORK}/init_boot" \
  --out-name raw_ksu.img

"${AVBROOT_BIN}" avb pack \
  --input-info "${WORK}/init_boot/avb.toml" \
  --input-raw "${WORK}/init_boot/raw_ksu.img" \
  -o "${WORK}/staged/init_boot_ksu.img" -q

# Hard-audit patched init_boot_ksu.img (dynamic os_version, init.real == orig/init,
# bit-for-bit kernelsu.ko & ksuinit, adb_root=0 lock, and single RANDSTRUCT vermagic)
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/staged/init_boot_ksu.img" \
  --output-info "${WORK}/init_boot/new_avb.toml" \
  --output-raw "${WORK}/init_boot/new_raw.img" -q
(
  cd "${WORK}/init_boot/new_b"
  "${AVBROOT_BIN}" boot unpack -i ../new_raw.img -q
)
"${AVBROOT_BIN}" cpio unpack \
  -i "${WORK}/init_boot/new_b/ramdisk.img.0" \
  --output-info "${WORK}/init_boot/new_cpio.toml" \
  --output-tree "${WORK}/init_boot/new_tree" -q

python3 - "${WORK}/init_boot" "${CI_DIR}" "${VERMAGIC_LOG}" <<'PY'
import hashlib, os, re, sys

ib_dir, ci_dir, vm_log = sys.argv[1:4]

def h256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def extract_os_version(toml_path):
    txt = open(toml_path, encoding="utf-8").read()
    m = re.search(r"^\s*os_version\s*=\s*([0-9a-fxA-FX]+)", txt, re.M)
    if not m:
        raise SystemExit(f"ERROR: os_version not found in {toml_path}")
    return int(m.group(1), 0), txt

orig_osv, _ = extract_os_version(os.path.join(ib_dir, "orig_b/boot.toml"))
new_osv, new_toml = extract_os_version(os.path.join(ib_dir, "new_b/boot.toml"))
if new_osv != orig_osv:
    raise SystemExit(f"ERROR: init_boot os_version drifted! orig={hex(orig_osv)} new={hex(new_osv)}")
if "[v4_extra]" not in new_toml:
    raise SystemExit("ERROR: Missing [v4_extra] in patched init_boot boot.toml!")

orig_init = os.path.join(ib_dir, "orig_tree/init")
new_tree = os.path.join(ib_dir, "new_tree")
for req in ("init", "init.real", "kernelsu.ko", "ksu_config"):
    if not os.path.isfile(os.path.join(new_tree, req)):
        raise SystemExit(f"ERROR: Missing /{req} inside patched init_boot ramdisk!")

if h256(os.path.join(new_tree, "init.real")) != h256(orig_init):
    raise SystemExit("ERROR: /init.real inside patched init_boot does NOT match official /init!")
if h256(os.path.join(new_tree, "kernelsu.ko")) != h256(os.path.join(ci_dir, "kernelsu.ko")):
    raise SystemExit("ERROR: /kernelsu.ko altered inside init_boot!")
if h256(os.path.join(new_tree, "init")) != h256(os.path.join(ci_dir, "ksuinit-aarch64")):
    raise SystemExit("ERROR: /init altered inside init_boot!")

ksu_cfg = open(os.path.join(new_tree, "ksu_config"), "r", encoding="utf-8").read().strip()
if "force_feature=adb_root:0" not in ksu_cfg:
    raise SystemExit(f"ERROR: Expected force_feature=adb_root:0 in /ksu_config, got {ksu_cfg!r}")

# Assert single unified RANDSTRUCT vermagic across ALL swapped DLKM/vkb modules AND kernelsu.ko
ksu_bytes = open(os.path.join(new_tree, "kernelsu.ko"), "rb").read()
m_vm = re.search(rb"\x00vermagic=([^\x00]+)\x00", ksu_bytes)
if not m_vm:
    raise SystemExit("ERROR: Missing vermagic in kernelsu.ko!")
ksu_vm = m_vm.group(1).decode("utf-8", "replace")
all_vms = {l.strip() for l in open(vm_log, encoding="utf-8") if l.strip()} | {ksu_vm}
if len(all_vms) != 1:
    raise SystemExit(f"ERROR: Multiple vermagics across 6 kernel partitions: {sorted(all_vms)}")

print(f"  [OK] init_boot dynamic os_version={hex(new_osv)} preserved")
print("  [OK] /init.real == official /init, /kernelsu.ko & /init bit-for-bit identical to CI")
print(f"  [OK] /ksu_config verified: {ksu_cfg}")
print(f"  [OK] Single unified RANDSTRUCT vermagic across ALL swapped modules + kernelsu.ko")
PY

OUT_ROOT="${OUT_DIR}/frankel-ota_update-${OTA_VER}-2b-root.zip"
OUT_RESCUE="${OUT_DIR}/frankel-ota_update-${OTA_VER}-2b-rescue.zip"

echo "=== [6/8] Signing Daily Root OTA (avbroot prompts interactively for passphrases) ==="
"${AVBROOT_BIN}" ota patch \
  --input "${OTA_IN}" \
  --output "${OUT_ROOT}" \
  --key-avb "${KEY_AVB}" \
  --key-ota "${KEY_OTA}" \
  --cert-ota "${CERT_OTA}" \
  --prepatched "${WORK}/staged/init_boot_ksu.img" \
  --replace boot "${WORK}/staged/boot.img" \
  --replace dtbo "${WORK}/staged/dtbo.img" \
  --replace vendor_kernel_boot "${WORK}/staged/vendor_kernel_boot.img" \
  --replace system_dlkm "${WORK}/staged/system_dlkm.img" \
  --replace vendor_dlkm "${WORK}/staged/vendor_dlkm.img"

if [[ "${BUILD_RESCUE}" -eq 1 ]]; then
  echo "=== [6b/8] Signing same-key Pure Stock-Kernel Emergency Rescue OTA (--rootless) ==="
  "${AVBROOT_BIN}" ota patch \
    --input "${OTA_IN}" \
    --output "${OUT_RESCUE}" \
    --key-avb "${KEY_AVB}" \
    --key-ota "${KEY_OTA}" \
    --cert-ota "${CERT_OTA}" \
    --rootless
fi

echo "=== [7/8] Cryptographic verification (avbroot ota verify --fail-if-missing, incl. otacerts.zip) ==="
"${AVBROOT_BIN}" ota verify \
  --input "${OUT_ROOT}" \
  --cert-ota "${CERT_OTA}" \
  --public-key-avb "${PKMD_AVB}" \
  --fail-if-missing

if [[ "${BUILD_RESCUE}" -eq 1 ]]; then
  "${AVBROOT_BIN}" ota verify \
    --input "${OUT_RESCUE}" \
    --cert-ota "${CERT_OTA}" \
    --public-key-avb "${PKMD_AVB}" \
    --fail-if-missing
fi

echo "=== [8/8] Deep post-sign audit (dynamic rollback_index, flags=0, 6/6 partition parity) ==="
python3 - "${AVBROOT_BIN}" "${OTA_IN}" "${OUT_ROOT}" "${OUT_RESCUE}" "${BUILD_RESCUE}" "${WORK}/staged" "${WORK}/orig" "${PKMD_AVB}" "${WORK}/audit" <<'PY'
import hashlib, os, re, subprocess, sys

avbroot, ota_orig, out_root, out_rescue, build_rescue, staged, orig_dir, pkmd_path, audit_dir = sys.argv[1:10]
build_rescue = build_rescue == "1"

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_avb_info(img_path):
    info = subprocess.check_output([avbroot, "avb", "info", "-i", img_path], text=True)
    m_alg = re.search(r"algorithm_type:\s*([A-Za-z0-9_]+),", info)
    m_ri = re.search(r"rollback_index:\s*(\d+),", info)
    m_fl = re.search(r"rollback_index:\s*\d+,\s*\n\s*flags:\s*(\d+),", info)
    m_pk = re.search(r'public_key:\s*"([0-9a-f]*)"', info)
    parts = set(re.findall(r'partition_name:\s*"([^"]+)"', info))
    return {
        "alg": m_alg.group(1) if m_alg else None,
        "ri": int(m_ri.group(1)) if m_ri else None,
        "flags": int(m_fl.group(1)) if m_fl else None,
        "pk": m_pk.group(1) if m_pk else "",
        "parts": parts,
    }

expected_pkmd_hex = open(pkmd_path, "rb").read().hex()

# Baseline from official OTA's single-root vbmeta and all 6 kernel-coupled + core partitions
orig_vb = parse_avb_info(os.path.join(orig_dir, "vbmeta.img"))
if orig_vb["alg"] != "Sha256Rsa4096" or orig_vb["flags"] != 0:
    raise SystemExit(f"ERROR: Unexpected official vbmeta baseline: {orig_vb}")
print(f"  Official vbmeta baseline: alg={orig_vb['alg']}, ri={orig_vb['ri']}, flags={orig_vb['flags']}, descriptors={len(orig_vb['parts'])}")

check_parts = ["vbmeta", "boot", "dtbo", "init_boot", "vendor_kernel_boot", "system_dlkm", "vendor_dlkm"]
orig_part_meta = {p: parse_avb_info(os.path.join(orig_dir, f"{p}.img")) for p in check_parts}

def audit_signed_ota(ota_path, label, is_root):
    sub = os.path.join(audit_dir, label)
    os.makedirs(sub, exist_ok=True)
    cmd = [avbroot, "ota", "extract", "--log-level", "warn", "-i", ota_path, "-d", sub]
    for p in check_parts:
        cmd += ["-p", p]
    subprocess.run(cmd, check=True)

    # 1. Dynamic single-root vbmeta comparison
    vb = parse_avb_info(os.path.join(sub, "vbmeta.img"))
    if vb["alg"] != orig_vb["alg"]:
        raise SystemExit(f"ERROR: {label} vbmeta algorithm mismatch: {vb['alg']} != {orig_vb['alg']}")
    if vb["ri"] != orig_vb["ri"]:
        raise SystemExit(f"ERROR: {label} vbmeta rollback_index mismatch! {vb['ri']} != official {orig_vb['ri']}")
    if vb["flags"] != 0:
        raise SystemExit(f"ERROR: {label} vbmeta flags != 0 ({vb['flags']}) — verity would be weakened!")
    if vb["pk"] != expected_pkmd_hex:
        raise SystemExit(f"ERROR: {label} vbmeta public_key != avb_pkmd.bin!")
    if vb["parts"] != orig_vb["parts"]:
        raise SystemExit(f"ERROR: {label} vbmeta descriptor set mismatch: {sorted(vb['parts'])} != {sorted(orig_vb['parts'])}")

    # 2. Dynamic rollback_index / flags / algorithm_type check across all 6 kernel-coupled AVB partitions
    for p in check_parts[1:]:
        pm = parse_avb_info(os.path.join(sub, f"{p}.img"))
        om = orig_part_meta[p]
        if (pm["alg"], pm["ri"], pm["flags"]) != (om["alg"], om["ri"], om["flags"]):
            raise SystemExit(f"ERROR: {label} {p}.img AVB metadata drifted: {pm} != {om}")

    # 3. Byte-for-byte payload check of all 6 kernel-coupled partitions
    if is_root:
        mapping = {
            "boot": "boot.img",
            "dtbo": "dtbo.img",
            "init_boot": "init_boot_ksu.img",
            "vendor_kernel_boot": "vendor_kernel_boot.img",
            "system_dlkm": "system_dlkm.img",
            "vendor_dlkm": "vendor_dlkm.img",
        }
        for p, staged_fn in mapping.items():
            h_ota = sha256_file(os.path.join(sub, f"{p}.img"))
            h_stg = sha256_file(os.path.join(staged, staged_fn))
            if h_ota != h_stg:
                raise SystemExit(f"ERROR: {label} {p}.img != staged/{staged_fn} ({h_ota} != {h_stg})")
        print(f"  [OK] {label}: vbmeta ri={vb['ri']}, flags=0, {len(vb['parts'])}/{len(orig_vb['parts'])} descriptors, ALL 6/6 staged partitions BIT-FOR-BIT IDENTICAL")
    else:
        for p in check_parts[1:]:
            h_ota = sha256_file(os.path.join(sub, f"{p}.img"))
            h_orig = sha256_file(os.path.join(orig_dir, f"{p}.img"))
            if h_ota != h_orig:
                raise SystemExit(f"ERROR: {label} {p}.img != official stock {p}.img!")
        print(f"  [OK] {label}: vbmeta ri={vb['ri']}, flags=0, {len(vb['parts'])}/{len(orig_vb['parts'])} descriptors, ALL 6/6 stock partitions BIT-FOR-BIT IDENTICAL")

audit_signed_ota(out_root, "daily_root", True)
if build_rescue:
    audit_signed_ota(out_rescue, "emergency_rescue", False)
PY

python3 - "${OUT_DIR}" "${OUT_ROOT}" "${OUT_RESCUE}" "${BUILD_RESCUE}" <<'PY'
import hashlib, os, sys

out_dir, out_root, out_rescue, build_rescue = sys.argv[1:5]
files = [out_root] + ([out_rescue] if build_rescue == "1" else [])
lines = []
for fp in files:
    h = hashlib.sha256()
    with open(fp, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    lines.append(f"{h.hexdigest()}  {os.path.basename(fp)}")
sums_file = os.path.join(out_dir, "SHA256SUMS.txt")
open(sums_file, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("Generated SHA256SUMS.txt:")
for l in lines:
    print(" ", l)
PY

echo "=== PHASE 2 DUAL-OTA SIGNING & VERIFICATION 100% PASSED ==="
