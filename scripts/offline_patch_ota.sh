#!/usr/bin/env bash
# Zero-compile offline Phase 2 assembly, dual-OTA signing, and anti-brick audit
# for Google Pixel 10 (frankel / muzel) GrapheneOS Android 17 + Plan 2B (CONFIG_KSU=m).
#
# Security & Anti-Brick Guarantees:
# - ZERO private keys or passphrases stored in this script; avbroot prompts
#   interactively on /dev/tty for avb.key and ota.key passphrases.
# - Portable across macOS (ARM64/x86_64) and Linux.
# - Verifies official GrapheneOS OTA (fail-closed by default against pinned official
#   frankel AVB pkmd 3f7415ea...), pre-device == frankel, --min-ver anti-downgrade
#   (avbroot#598 hardware ARB guard), CI SHA256SUMS.txt, optional GitHub provenance
#   attestations across all 11 CI Release files, exact version match (or explicit
#   --allow-userland-only-reuse backed by official_image_lz4_sha256), dtbo & dtb
#   bit-for-bit parity, Image.lz4 embedded signing_key.x509 DER, single RANDSTRUCT
#   vermagic across all swapped modules + kernelsu.ko, zero compressed .ko.* or
#   missing ramdisk modules, depends/alias/softdep parity, exact /ksu_config byte
#   match (`force_feature=adb_root:0`), init.real == original /init, dynamic Boot
#   Header v4 os_version preservation, fail-closed AVB metadata (all descriptor
#   flags == 0 & rollback_index_location == 0), and full 36-partition payload.bin
#   manifest parity (proving all 23 Google hardware-ARB firmware partitions + 4
#   untouched AVB partitions stay 100% bit-for-bit identical, plus super VAB COW
#   headroom and abl bootloader ARB change detection).
# - Always generates BOTH the Daily Root OTA and a same-key Pure Stock-Kernel
#   Rootless Emergency Rescue OTA (--rootless) unless --no-rescue is specified.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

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
  --official-ota-cert <path>               Pinned official GrapheneOS frankel OTA cert (required unless --unsafe-skip-official-verify)
  --official-avb-pkmd <path>               Pinned official GrapheneOS frankel AVB pkmd (required unless --unsafe-skip-official-verify)
  --expected-official-pkmd-sha256 <h>      64-hex SHA-256 pin on --official-avb-pkmd (default: official frankel 3f7415ea...)
  --expected-official-ota-cert-sha256 <h>  64-hex SHA-256 pin on --official-ota-cert (default: official frankel f48ad1f6...)
  --unsafe-skip-official-verify            Skip official GrapheneOS OTA signature verification (NOT recommended)
  --expected-pkmd-sha256 <h>               Optional 64-hex SHA-256 assertion on your --pkmd-avb
  --min-ver <10-digit>                     Required (unless --unsafe-skip-arb-check): refuse OTA < min-ver (ARB anti-downgrade)
  --current-bootloader <str>               Required (unless --unsafe-skip-arb-check): current ro.boot.bootloader (2x sideload ARB guard)
  --current-baseband <str>                 Optional: current ro.boot.baseband (also flags firmware change if baseband bumped)
  --unsafe-skip-arb-check                  Explicitly bypass mandatory --min-ver / --current-bootloader checks (NOT recommended)
  --verify-attestation                     Verify CI artifact provenance via `gh attestation verify` (all 11 assets)
  --repo <owner/name>                 GitHub repo for attestation verify (default: Jay-Void-BA/pixel10-gos-2b-kernel)
  --allow-userland-only-reuse         Permit reusing a prior CI build ONLY when official_image_lz4_sha256, dtbo, dtb & kernel match
  --no-rescue                         Skip generating the same-key stock-kernel rescue OTA (not recommended)
  --tmp-dir <dir>                     Temporary working directory root (default: <out-dir>/.phase2_tmp)
  -h, --help                          Show this help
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
EXPECTED_OFFICIAL_PKMD_SHA256="3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7"
EXPECTED_OFFICIAL_OTA_CERT_SHA256="f48ad1f626b21dc9781b5c1c6f2c00b1e5b5d0aace2ba80772efdccd677de36d"
UNSAFE_SKIP_OFFICIAL_VERIFY=0
EXPECTED_PKMD_SHA256=""
MIN_VER=""
CURRENT_BOOTLOADER=""
CURRENT_BASEBAND=""
UNSAFE_SKIP_ARB_CHECK=0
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
    --expected-official-pkmd-sha256) EXPECTED_OFFICIAL_PKMD_SHA256="${2:?Missing value for --expected-official-pkmd-sha256}"; shift 2 ;;
    --expected-official-pkmd-sha256=*) EXPECTED_OFFICIAL_PKMD_SHA256="${1#*=}"; shift ;;
    --expected-official-ota-cert-sha256) EXPECTED_OFFICIAL_OTA_CERT_SHA256="${2:?Missing value for --expected-official-ota-cert-sha256}"; shift 2 ;;
    --expected-official-ota-cert-sha256=*) EXPECTED_OFFICIAL_OTA_CERT_SHA256="${1#*=}"; shift ;;
    --unsafe-skip-official-verify) UNSAFE_SKIP_OFFICIAL_VERIFY=1; shift ;;
    --expected-pkmd-sha256) EXPECTED_PKMD_SHA256="${2:?Missing value for --expected-pkmd-sha256}"; shift 2 ;;
    --min-ver) MIN_VER="${2:?Missing value for --min-ver}"; shift 2 ;;
    --min-ver=*) MIN_VER="${1#*=}"; shift ;;
    --current-bootloader) CURRENT_BOOTLOADER="${2:?Missing value for --current-bootloader}"; shift 2 ;;
    --current-bootloader=*) CURRENT_BOOTLOADER="${1#*=}"; shift ;;
    --current-baseband) CURRENT_BASEBAND="${2:?Missing value for --current-baseband}"; shift 2 ;;
    --current-baseband=*) CURRENT_BASEBAND="${1#*=}"; shift ;;
    --unsafe-skip-arb-check) UNSAFE_SKIP_ARB_CHECK=1; shift ;;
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

if [[ -n "${MIN_VER}" && ! "${MIN_VER}" =~ ^[0-9]{10}$ ]]; then
  echo "ERROR: Invalid 10-digit --min-ver: ${MIN_VER}" >&2
  exit 1
fi
if [[ "${UNSAFE_SKIP_ARB_CHECK}" -eq 0 ]]; then
  if [[ -z "${MIN_VER}" || -z "${CURRENT_BOOTLOADER}" ]]; then
    echo "ERROR: HARD-BRICK GUARD (avbroot#598): --min-ver and --current-bootloader are REQUIRED (fail-closed)!" >&2
    echo "       Connect Pixel 10 (frankel) over adb when using upgrade_frankel.sh, or pass --min-ver <10-digit> --current-bootloader <ro.boot.bootloader> explicitly." >&2
    echo "       Pass --unsafe-skip-arb-check ONLY if you have already verified OTA version & bootloader ARB manually." >&2
    exit 1
  fi
fi
if [[ "${UNSAFE_SKIP_OFFICIAL_VERIFY}" -eq 0 ]]; then
  if [[ -z "${OFFICIAL_OTA_CERT}" || -z "${OFFICIAL_AVB_PKMD}" ]]; then
    echo "ERROR: Both --official-ota-cert and --official-avb-pkmd are required by default (fail-closed)." >&2
    echo "       Pass --unsafe-skip-official-verify ONLY if you intentionally skip official OTA verification." >&2
    exit 1
  fi
  if [[ ! "${EXPECTED_OFFICIAL_PKMD_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "ERROR: --expected-official-pkmd-sha256 must be a non-empty 64-hex SHA-256 pin (fail-closed)." >&2
    exit 1
  fi
  if [[ ! "${EXPECTED_OFFICIAL_OTA_CERT_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "ERROR: --expected-official-ota-cert-sha256 must be a non-empty 64-hex SHA-256 pin (fail-closed)." >&2
    exit 1
  fi
fi

for tool in "${AVBROOT_BIN}" "${AFSR_BIN}" "${KSUD_BIN}" python3 lz4 zstd tar; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: Required tool not found: ${tool}" >&2
    exit 1
  fi
done

# Enforce avbroot >= 3.41.0 for Android 17 QPR2 payload.bin compatibility
# (SuperBlockDevice protobuf field, 8 MiB chunk size, and zstd VAB CoW).
MIN_AVBROOT_VERSION="3.41.0"
AVBROOT_VER_OUT="$("${AVBROOT_BIN}" --version 2>&1 || true)"
python3 - "${AVBROOT_VER_OUT}" "${MIN_AVBROOT_VERSION}" <<'PY'
import re, sys

raw, min_ver = sys.argv[1].strip(), sys.argv[2].strip()
m = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", raw)
if not m:
    raise SystemExit(
        f"ERROR: Could not parse avbroot version from {raw!r} (require >= {min_ver} for Android 17 QPR2 OTAs)."
    )
cur = tuple(int(x) for x in m.groups())
req = tuple(int(x) for x in min_ver.split("."))
if cur < req:
    raise SystemExit(
        f"ERROR: avbroot {cur[0]}.{cur[1]}.{cur[2]} is below minimum {min_ver}! "
        "Android 17 QPR2 OTAs require avbroot >= 3.41.0 (SuperBlockDevice protobuf, 8 MiB chunks, zstd VAB CoW)."
    )
PY

if [[ "${UNSAFE_SKIP_OFFICIAL_VERIFY}" -eq 0 ]]; then
  for f in "${OFFICIAL_OTA_CERT}" "${OFFICIAL_AVB_PKMD}"; do
    if [[ ! -f "${f}" ]]; then
      echo "ERROR: Official GrapheneOS verification key not found: ${f}" >&2
      exit 1
    fi
  done
fi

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
if [[ ! -f "${SCRIPT_DIR}/verify_phase2_parity.py" ]]; then
  echo "ERROR: Missing helper script: ${SCRIPT_DIR}/verify_phase2_parity.py" >&2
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

# Verify CI SHA256SUMS.txt (strict lowercase 64-hex, no CRLF/traversal/duplicates/extras, exact 10 required CI artifacts)
sums_path = os.path.join(ci_dir, "SHA256SUMS.txt")
if not os.path.isfile(sums_path):
    raise SystemExit(f"ERROR: Missing {sums_path}")
import re
required_sum_files = {
    "Image.lz4", "dtb.img", "dtbo.img", "kernelsu.ko", "ksuinit-aarch64",
    "signed-modules.tar.zst", "signing_key.x509", "muzel.config",
    "KSU_SYMBOL_AUDIT.txt", "BUILD_INFO.txt",
}
seen_sum_files = set()
checked = 0
with open(sums_path, "r", encoding="utf-8", newline="") as sf:
    for lineno, raw_line in enumerate(sf, 1):
        if "\r" in raw_line:
            raise SystemExit(f"ERROR: Forbidden CR/CRLF in SHA256SUMS.txt at line {lineno}")
        line = raw_line.rstrip("\n")
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise SystemExit(f"ERROR: Malformed SHA256SUMS.txt entry at line {lineno}: {line!r}")
        want_hex = parts[0]
        rel_name = parts[1][1:] if parts[1].startswith("*") else parts[1]
        if (
            not rel_name
            or rel_name in (".", "..")
            or "/" in rel_name
            or "\\" in rel_name
            or "\x00" in rel_name
            or os.path.basename(rel_name) != rel_name
        ):
            raise SystemExit(f"ERROR: Forbidden path in SHA256SUMS.txt at line {lineno}: {rel_name!r}")
        if rel_name in seen_sum_files:
            raise SystemExit(f"ERROR: Duplicate entry in SHA256SUMS.txt at line {lineno}: {rel_name!r}")
        fp = os.path.join(ci_dir, rel_name)
        if not os.path.isfile(fp):
            raise SystemExit(f"ERROR: Missing CI artifact listed in SHA256SUMS.txt: {rel_name}")
        h = hashlib.sha256()
        with open(fp, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != want_hex:
            raise SystemExit(f"ERROR: SHA-256 mismatch on CI artifact {rel_name}!")
        seen_sum_files.add(rel_name)
        checked += 1
if seen_sum_files != required_sum_files:
    missing_sums = sorted(required_sum_files - seen_sum_files)
    extra_sums = sorted(seen_sum_files - required_sum_files)
    raise SystemExit(
        f"ERROR: SHA256SUMS.txt entry set mismatch! missing={missing_sums}, extra={extra_sums}"
    )
print(f"  [OK] Verified {checked} CI artifacts against SHA256SUMS.txt (exact 10 required entries, zero extras)")
PY

if [[ "${VERIFY_ATTESTATION}" -eq 1 ]]; then
  if ! command -v gh >/dev/null 2>&1; then
    echo "ERROR: --verify-attestation requested but gh CLI not found" >&2
    exit 1
  fi
  echo "  Verifying GitHub build provenance attestations (all 11 CI Release assets)..."
  SIGNER_WF="${ATTEST_REPO}/.github/workflows/build-muzel-ksu.yml"
  for asset in Image.lz4 dtb.img dtbo.img kernelsu.ko ksuinit-aarch64 signed-modules.tar.zst signing_key.x509 muzel.config KSU_SYMBOL_AUDIT.txt BUILD_INFO.txt SHA256SUMS.txt; do
    gh attestation verify "${CI_DIR}/${asset}" \
      --repo "${ATTEST_REPO}" \
      --signer-workflow "${SIGNER_WF}" \
      --deny-self-hosted-runners >/dev/null
    echo "  [OK] Attestation verified: ${asset}"
  done
fi

if [[ "${UNSAFE_SKIP_OFFICIAL_VERIFY}" -eq 0 ]]; then
  python3 - "${OFFICIAL_AVB_PKMD}" "${EXPECTED_OFFICIAL_PKMD_SHA256}" "${OFFICIAL_OTA_CERT}" "${EXPECTED_OFFICIAL_OTA_CERT_SHA256}" <<'PY'
import hashlib, sys

pkmd_path, expected_pkmd, cert_path, expected_cert = (
    sys.argv[1],
    sys.argv[2].strip().lower(),
    sys.argv[3],
    sys.argv[4].strip().lower(),
)
data = open(pkmd_path, "rb").read()
if len(data) != 1032:
    raise SystemExit(f"ERROR: Official frankel AVB pkmd must be 1032 bytes, got {len(data)}")
actual_pkmd = hashlib.sha256(data).hexdigest()
if not expected_pkmd or actual_pkmd != expected_pkmd:
    raise SystemExit(
        f"ERROR: Official GrapheneOS frankel AVB pkmd SHA-256 mismatch! "
        f"expected={expected_pkmd} actual={actual_pkmd}"
    )
cert_data = open(cert_path, "rb").read()
actual_cert = hashlib.sha256(cert_data).hexdigest()
if not expected_cert or actual_cert != expected_cert:
    raise SystemExit(
        f"ERROR: Official GrapheneOS frankel OTA cert SHA-256 mismatch! "
        f"expected={expected_cert} actual={actual_cert}"
    )
print(
    f"  [OK] Official GrapheneOS frankel trust anchors pinned "
    f"(pkmd=1032B sha256={actual_pkmd[:16]}..., ota_cert sha256={actual_cert[:16]}...)"
)
PY
  echo "  Verifying official GrapheneOS frankel OTA cryptographic signature..."
  "${AVBROOT_BIN}" ota verify \
    --input "${OTA_IN}" \
    --cert-ota "${OFFICIAL_OTA_CERT}" \
    --public-key-avb "${OFFICIAL_AVB_PKMD}" \
    --fail-if-missing
  echo "  [OK] Official GrapheneOS OTA cryptographically verified!"
else
  echo "  [WARN] --unsafe-skip-official-verify set: skipped official GrapheneOS OTA signature check!" >&2
fi

echo "=== [2/8] Verify OTA device=frankel, anti-downgrade, version alignment & CI Image.lz4/cert homogeneity ==="
OTA_META_OUT="$(python3 - "${OTA_IN}" "${CI_DIR}" "${ALLOW_USERLAND_REUSE}" "${MIN_VER}" <<'PY'
import os, re, subprocess, sys, zipfile

ota_in, ci_dir, allow_reuse, min_ver = sys.argv[1], sys.argv[2], sys.argv[3] == "1", sys.argv[4].strip()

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

if min_ver and int(ota_ver) < int(min_ver):
    raise SystemExit(
        f"ERROR: HARD-BRICK GUARD (avbroot#598): Refusing downgrade OTA {ota_ver} < installed --min-ver {min_ver}! "
        "Bootloader anti-rollback bricks are NOT recoverable even with OEM unlocking enabled."
    )
if min_ver:
    print(f"  [OK] Anti-downgrade guard passed: OTA={ota_ver} >= installed --min-ver={min_ver}", file=sys.stderr)
else:
    print(
        "  [WARN] --min-ver not provided; anti-downgrade guard inactive! "
        "Verify manually that OTA version >= installed OS version (avbroot#598).",
        file=sys.stderr,
    )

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
            "(strict official_image_lz4_sha256 + dtbo + dtb + kernel release + module parity still enforced!)",
            file=sys.stderr,
        )
    else:
        print(f"  [OK] Exact version match: frankel OTA={ota_ver} == CI frankel_stable={ci_stable}", file=sys.stderr)
else:
    print(
        "  [WARN] CI BUILD_INFO.txt has no frankel_stable field; "
        "relying on official_image_lz4_sha256 + dtbo + dtb + kernel release checks",
        file=sys.stderr,
    )

# Zero-trust offline check: signing_key.x509 DER literally embedded inside Image.lz4
cert_der = open(os.path.join(ci_dir, "signing_key.x509"), "rb").read()
img_raw = subprocess.check_output(["lz4", "-d", "-c", os.path.join(ci_dir, "Image.lz4")])
if img_raw.count(cert_der) != 1:
    raise SystemExit("ERROR: CI signing_key.x509 DER not found once inside CI Image.lz4!")
ksu_ver = bi.get("ksu_version", "unknown")
print(f"  [OK] Pre-device=frankel & CI Image.lz4 embeds signing_key.x509 DER (count=1, ksu_version={ksu_ver})", file=sys.stderr)
print(f"{ota_ver}|{ksu_ver}")
PY
)"
OTA_VER="${OTA_META_OUT%%|*}"
CI_KSU_VERSION="${OTA_META_OUT#*|}"

mkdir -p "${WORK}/orig" "${WORK}/ci_mods" "${WORK}/staged"
zstd -d -c "${CI_DIR}/signed-modules.tar.zst" | tar -C "${WORK}/ci_mods" -xf -

echo "=== [3/8] Extract official partitions & verify kernel/official-image/dtbo/dtb/firmware baseline ==="
"${AVBROOT_BIN}" ota extract --log-level warn \
  --input "${OTA_IN}" \
  --directory "${WORK}/orig" \
  -p vbmeta -p boot -p dtbo -p init_boot -p vendor_kernel_boot -p system_dlkm -p vendor_dlkm -p abl -p modem

FW_INFO="$(python3 - "${WORK}/orig/abl.img" "${WORK}/orig/modem.img" "${CURRENT_BOOTLOADER}" "${CURRENT_BASEBAND}" <<'PY'
import re, sys

abl_bytes = open(sys.argv[1], "rb").read()
modem_bytes = open(sys.argv[2], "rb").read()
cur_bl = sys.argv[3].strip()
cur_md = sys.argv[4].strip()

m_bl = re.search(rb"deepspace-[0-9A-Za-z._-]+", abl_bytes)
m_md = re.search(rb"g5400i-[0-9A-Za-z._-]+", modem_bytes)
ota_bl = m_bl.group(0).decode("ascii", "replace") if m_bl else "unknown"
ota_md = m_md.group(0).decode("ascii", "replace") if m_md else "unknown"
print(f"  [INFO] Official OTA firmware: bootloader={ota_bl}, baseband={ota_md}", file=sys.stderr)

bl_changed = "0"
md_changed = "0"
md_unchecked = "0"
if ota_bl == "unknown":
    bl_changed = "1"
    print(
        "  [WARN] Could not parse deepspace-* from abl.img; failing closed -> treating bootloader firmware as CHANGED "
        "(compare version-bootloader manually and plan for 2x sideload if bumped)!",
        file=sys.stderr,
    )
elif cur_bl:
    if ota_bl != cur_bl:
        bl_changed = "1"
        print(
            f"  [!!! ARB ALERT !!!] Bootloader CHANGED: device={cur_bl} -> OTA={ota_bl}! "
            "After 1st sideload + VAB merge (snapshot-update-status:none), you MUST sideload this EXACT same OTA a 2nd time (avbroot#598)!",
            file=sys.stderr,
        )
    else:
        print(f"  [OK] Bootloader unchanged ({ota_bl} == device {cur_bl}).", file=sys.stderr)
else:
    bl_changed = "1"
    print(
        f"  [WARN] --current-bootloader not provided (--unsafe-skip-arb-check); failing closed -> flagging 2x sideload check for OTA bootloader ({ota_bl})!",
        file=sys.stderr,
    )

if ota_md == "unknown":
    md_changed = "1"
    print(
        "  [WARN] Could not parse g5400i-* from modem.img; failing closed -> treating baseband firmware as CHANGED!",
        file=sys.stderr,
    )
elif cur_md:
    if ota_md != cur_md:
        md_changed = "1"
        print(
            f"  [!!! ARB ALERT !!!] Baseband CHANGED: device={cur_md} -> OTA={ota_md}! "
            "Hardware modem firmware changed; plan for 2x sideload after VAB merge (avbroot#598)!",
            file=sys.stderr,
        )
    else:
        print(f"  [OK] Baseband unchanged ({ota_md} == device {cur_md}).", file=sys.stderr)
else:
    md_unchecked = "1"
    print(
        f"  [WARN] --current-baseband not provided; baseband firmware NOT compared against device (verify ro.boot.baseband == {ota_md} manually)!",
        file=sys.stderr,
    )

if bl_changed == "0" and md_changed == "0" and md_unchecked == "0":
    print("  [OK] Bootloader and baseband firmware unchanged; single sideload suffices.", file=sys.stderr)
elif bl_changed == "0" and md_changed == "0" and md_unchecked == "1":
    print("  [OK] Bootloader unchanged; baseband NOT verified (pass --current-baseband to verify).", file=sys.stderr)
print(f"{ota_bl}|{ota_md}|{bl_changed}|{md_changed}|{md_unchecked}")
PY
)"
IFS='|' read -r OTA_BOOTLOADER OTA_BASEBAND BOOTLOADER_CHANGED BASEBAND_CHANGED BASEBAND_UNCHECKED <<< "${FW_INFO}"

# Unpack official boot.img, dtbo.img, and vendor_kernel_boot.img before staging anything
mkdir -p "${WORK}/boot/b" "${WORK}/dtbo" "${WORK}/vkb/b"
"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/boot.img" \
  --output-info "${WORK}/boot/avb.toml" \
  --output-raw "${WORK}/boot/raw_orig.img" -q
(
  cd "${WORK}/boot/b"
  "${AVBROOT_BIN}" boot unpack -i ../raw_orig.img -q
)

"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/dtbo.img" \
  --output-info "${WORK}/dtbo/avb.toml" \
  --output-raw "${WORK}/dtbo/raw_orig.img" -q

"${AVBROOT_BIN}" avb unpack \
  -i "${WORK}/orig/vendor_kernel_boot.img" \
  --output-info "${WORK}/vkb/avb.toml" \
  --output-raw "${WORK}/vkb/raw_orig.img" -q
(
  cd "${WORK}/vkb/b"
  "${AVBROOT_BIN}" boot unpack -i ../raw_orig.img -q
)

python3 "${SCRIPT_DIR}/verify_phase2_parity.py" \
  "${WORK}/boot/b/kernel.img" \
  "${WORK}/dtbo/raw_orig.img" \
  "${WORK}/vkb/b/dtb.img" \
  "${CI_DIR}" \
  "${OTA_VER}" \
  "${ALLOW_USERLAND_REUSE}"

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
cp -f "${CI_DIR}/dtb.img" "${WORK}/vkb/b/dtb.img"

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

def get_modinfo_all(data, key):
    return sorted(m.decode("utf-8", "replace") for m in re.findall(rb"\x00" + key + rb"=([^\x00]*)\x00", data))

targets = sorted(glob.glob(os.path.join(tree_dir, "**", "*.ko"), recursive=True))
if not targets:
    raise SystemExit(f"ERROR: Zero .ko modules found in {label}!")

dep_diffs = []
meta_diffs = []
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
    for mkey in (b"alias", b"softdep"):
        m_old = get_modinfo_all(dst_data, mkey)
        m_new = get_modinfo_all(src_data, mkey)
        if m_old != m_new:
            meta_diffs.append((name, mkey.decode(), m_old, m_new))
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
if meta_diffs:
    for item in meta_diffs[:10]:
        print(f"  [FAIL] MODINFO_DIFF in {label}: {item}", file=sys.stderr)
    raise SystemExit(
        f"ERROR: {len(meta_diffs)} module alias/softdep mismatch(es) in {label}! "
        "Official modules.alias/modules.softdep would be out of sync; refusing to pack."
    )

with open(vm_log, "a", encoding="utf-8") as fh:
    for vm in sorted(vms):
        fh.write(f"{label}\t{vm}\n")
print(f"  [OK] {label}: swapped {len(targets)} signed .ko (depends/alias/softdep diffs=0)")
PY
}

rd_idx=0
VKB_SWAPPED_RAMDISKS=0
for rd in "${RAMDISKS[@]}"; do
  mkdir -p "${WORK}/vkb/rd_${rd_idx}"
  "${AVBROOT_BIN}" cpio unpack \
    -i "${rd}" \
    --output-info "${WORK}/vkb/rd_${rd_idx}/cpio.toml" \
    --output-tree "${WORK}/vkb/rd_${rd_idx}/tree" -q
  # Avoid `find | grep -q` under `set -o pipefail` (causes macOS SIGPIPE 141 skip on >16 KiB output!)
  if [[ -n "$(find "${WORK}/vkb/rd_${rd_idx}/tree" -name '*.ko*' -print -quit)" ]]; then
    swap_modules_in_tree "${WORK}/vkb/rd_${rd_idx}/tree" "vendor_kernel_boot[ramdisk.${rd_idx}]"
    "${AVBROOT_BIN}" cpio pack \
      --input-info "${WORK}/vkb/rd_${rd_idx}/cpio.toml" \
      --input-tree "${WORK}/vkb/rd_${rd_idx}/tree" \
      -o "${rd}" -q
    VKB_SWAPPED_RAMDISKS=$((VKB_SWAPPED_RAMDISKS + 1))
  fi
  rd_idx=$((rd_idx + 1))
done
if [[ "${VKB_SWAPPED_RAMDISKS}" -lt 1 ]]; then
  echo "ERROR: Zero vendor_kernel_boot ramdisks had .ko modules swapped! Refusing silent skip." >&2
  exit 1
fi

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
import hashlib, os, posixpath, re, sys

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

# Audit CPIO entry types & POSIX permissions in orig_cpio.toml / new_cpio.toml
# (guards against non-executable /init PID-1 panic, symlink swaps, or duplicate CPIO entries)
def parse_cpio_entries(toml_path):
    raw_txt = open(toml_path, "r", encoding="utf-8").read()
    try:
        import tomllib
    except ImportError:
        entries = []
        cur = None
        for ln in raw_txt.splitlines():
            s = ln.strip()
            if s == "[[entries]]":
                if cur is not None:
                    entries.append(cur)
                cur = {}
            elif cur is not None and "=" in s:
                k, v = s.split("=", 1)
                cur[k.strip()] = v.strip().strip('"')
        if cur is not None:
            entries.append(cur)
    else:
        entries = tomllib.loads(raw_txt).get("entries", [])
    by_path = {}
    dups = set()
    for ent in entries:
        raw_p = str(ent.get("path", "")).strip()
        p = posixpath.normpath(raw_p.lstrip("/") or ".")
        if p in by_path:
            dups.add(p)
        by_path[p] = ent
    return by_path, dups

orig_cpio, orig_dups = parse_cpio_entries(os.path.join(ib_dir, "orig_cpio.toml"))
new_cpio, new_dups = parse_cpio_entries(os.path.join(ib_dir, "new_cpio.toml"))
req_cpio = ("init", "init.real", "kernelsu.ko", "ksu_config")
if "init" in orig_dups:
    raise SystemExit("ERROR: Duplicate init entry detected in orig_cpio.toml!")
dup_req = sorted(set(req_cpio) & new_dups)
if dup_req:
    raise SystemExit(f"ERROR: Duplicate CPIO entry detected in new_cpio.toml: {dup_req}")
orig_init_ent = orig_cpio.get("init")
if not orig_init_ent:
    raise SystemExit("ERROR: Missing init entry in orig_cpio.toml!")
if orig_init_ent.get("file_type") != "Regular":
    raise SystemExit(f"ERROR: Official /init in orig_cpio.toml must be Regular, got {orig_init_ent.get('file_type')!r}")
for name in req_cpio:
    ent = new_cpio.get(name)
    if not ent:
        raise SystemExit(f"ERROR: Missing {name} entry in new_cpio.toml!")
    if ent.get("file_type") != "Regular":
        raise SystemExit(f"ERROR: /{name} in new_cpio.toml must be Regular, got {ent.get('file_type')!r}")
    mode_s = str(ent.get("file_mode", "")).strip()
    if not re.fullmatch(r"[0-7]{3,4}", mode_s):
        raise SystemExit(f"ERROR: Invalid octal file_mode for /{name} in new_cpio.toml: {mode_s!r}")
    mode_i = int(mode_s, 8)
    if name == "init":
        if (mode_i & 0o500) != 0o500 or (mode_i & 0o6022) != 0:
            raise SystemExit(f"ERROR: Unsafe /init file_mode in new_cpio.toml: {mode_s}")
    elif name == "init.real":
        orig_mode = str(orig_init_ent.get("file_mode", "")).strip()
        if mode_s != orig_mode or (mode_i & 0o500) != 0o500 or (mode_i & 0o6002) != 0:
            raise SystemExit(
                f"ERROR: /init.real file_mode drifted ({mode_s} != official /init {orig_mode})!"
            )
    else:
        if (mode_i & 0o400) != 0o400 or (mode_i & 0o6022) != 0:
            raise SystemExit(f"ERROR: Unsafe /{name} file_mode in new_cpio.toml: {mode_s}")

if h256(os.path.join(new_tree, "init.real")) != h256(orig_init):
    raise SystemExit("ERROR: /init.real inside patched init_boot does NOT match official /init!")
if h256(os.path.join(new_tree, "kernelsu.ko")) != h256(os.path.join(ci_dir, "kernelsu.ko")):
    raise SystemExit("ERROR: /kernelsu.ko altered inside init_boot!")
if h256(os.path.join(new_tree, "init")) != h256(os.path.join(ci_dir, "ksuinit-aarch64")):
    raise SystemExit("ERROR: /init altered inside init_boot!")

raw_cfg = open(os.path.join(new_tree, "ksu_config"), "rb").read()
if raw_cfg != b"force_feature=adb_root:0":
    raise SystemExit(
        f"ERROR: Expected exact /ksu_config bytes b'force_feature=adb_root:0' (no NUL/newline), got {raw_cfg!r}"
    )

# Assert single unified RANDSTRUCT vermagic across ALL 3 swapped module partitions AND kernelsu.ko
ksu_bytes = open(os.path.join(new_tree, "kernelsu.ko"), "rb").read()
m_vm = re.search(rb"\x00vermagic=([^\x00]+)\x00", ksu_bytes)
if not m_vm:
    raise SystemExit("ERROR: Missing vermagic in kernelsu.ko!")
ksu_vm = m_vm.group(1).decode("utf-8", "replace")
if "RANDSTRUCT_" not in ksu_vm:
    raise SystemExit(f"ERROR: kernelsu.ko vermagic missing RANDSTRUCT_ seed: {ksu_vm!r}")

swapped_labels = set()
swapped_vms = set()
for line in open(vm_log, encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    lbl, vm = line.split("\t", 1)
    swapped_labels.add(lbl.split("[", 1)[0])
    swapped_vms.add(vm)

required_mod_parts = {"vendor_kernel_boot", "system_dlkm", "vendor_dlkm"}
if swapped_labels != required_mod_parts:
    raise SystemExit(
        f"ERROR: Not all module partitions were swapped! swapped={sorted(swapped_labels)}, expected={sorted(required_mod_parts)}"
    )
all_vms = swapped_vms | {ksu_vm}
if len(all_vms) != 1:
    raise SystemExit(f"ERROR: Multiple vermagics across 6 kernel partitions: {sorted(all_vms)}")
sole_vm = next(iter(all_vms))

# Cross-check module/kernelsu vermagic against CI BUILD_INFO.txt (fail-closed; blocks mixing GitHub/CNB artifacts)
bi = {}
bi_path = os.path.join(ci_dir, "BUILD_INFO.txt")
if not os.path.isfile(bi_path):
    raise SystemExit(f"ERROR: Missing required CI metadata file: {bi_path}")
for line in open(bi_path, encoding="utf-8"):
    if "=" in line:
        k, v = line.split("=", 1)
        bi[k.strip()] = v.strip()
bi_vm = bi.get("vermagic", "").strip()
bi_rel = bi.get("kernel_release", "").strip()
if not bi_vm or bi_vm == "unknown":
    raise SystemExit(f"ERROR: CI BUILD_INFO.txt missing valid vermagic (got {bi_vm!r}); refusing fail-open skip!")
if not bi_rel or bi_rel == "unknown":
    raise SystemExit(f"ERROR: CI BUILD_INFO.txt missing valid kernel_release (got {bi_rel!r}); refusing fail-open skip!")
if sole_vm != bi_vm:
    raise SystemExit(
        f"ERROR: Staged module vermagic ({sole_vm}) != CI BUILD_INFO.txt vermagic ({bi_vm})! "
        "Never mix Image.lz4 and signed-modules/kernelsu.ko across different builds."
    )
if not sole_vm.startswith(bi_rel + " "):
    raise SystemExit(
        f"ERROR: Staged module vermagic ({sole_vm}) does not match CI kernel_release ({bi_rel})!"
    )
bi_ksu_ver = bi.get("ksu_version", "").strip()
if not re.fullmatch(r"[0-9]+", bi_ksu_ver):
    raise SystemExit(f"ERROR: CI BUILD_INFO.txt missing valid ksu_version (got {bi_ksu_ver!r})!")
m_kv = re.search(rb"welcome to KernelSU version ([0-9]+)\b", ksu_bytes)
if not m_kv:
    raise SystemExit("ERROR: Embedded 'welcome to KernelSU version <N>' string missing in kernelsu.ko!")
ko_ksu_ver = m_kv.group(1).decode("ascii")
if ko_ksu_ver != bi_ksu_ver:
    raise SystemExit(
        f"ERROR: kernelsu.ko embedded version ({ko_ksu_ver}) != BUILD_INFO.txt ksu_version ({bi_ksu_ver})!"
    )

if "ci_image_lz4_sha256" in bi:
    bi_ci_img_sha = bi.get("ci_image_lz4_sha256", "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", bi_ci_img_sha):
        raise SystemExit(f"ERROR: Malformed/unknown ci_image_lz4_sha256 in BUILD_INFO.txt: {bi_ci_img_sha!r}")
    actual_ci_img_sha = h256(os.path.join(ci_dir, "Image.lz4"))
    if actual_ci_img_sha != bi_ci_img_sha:
        raise SystemExit(
            f"ERROR: CI Image.lz4 SHA-256 ({actual_ci_img_sha}) != BUILD_INFO.txt ci_image_lz4_sha256 ({bi_ci_img_sha})! "
            "Never mix Image.lz4 and modules/BUILD_INFO across different builds."
        )
else:
    print("  [WARN] Legacy BUILD_INFO.txt lacks ci_image_lz4_sha256; relying on SHA256SUMS.txt + vermagic binding.", file=sys.stderr)

print(f"  [OK] init_boot dynamic os_version={hex(new_osv)} preserved")
print("  [OK] new_cpio.toml verified (Regular files, safe executable /init & /init.real modes, zero duplicates)")
print("  [OK] /init.real == official /init, /kernelsu.ko & /init bit-for-bit identical to CI")
print("  [OK] /ksu_config verified exact bytes: force_feature=adb_root:0")
print("  [OK] Single unified RANDSTRUCT vermagic across vendor_kernel_boot + system_dlkm + vendor_dlkm + kernelsu.ko + BUILD_INFO.txt")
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

echo "=== [8/8] Deep post-sign audit (fail-closed AVB flags/ril, 6/6 kernel & all-36 payload parity) ==="
python3 - "${SCRIPT_DIR}" "${AVBROOT_BIN}" "${OTA_IN}" "${OUT_ROOT}" "${OUT_RESCUE}" "${BUILD_RESCUE}" "${WORK}/staged" "${WORK}/orig" "${PKMD_AVB}" "${WORK}/audit" <<'PY'
import hashlib, os, subprocess, sys

script_dir, avbroot, ota_orig, out_root, out_rescue, build_rescue, staged, orig_dir, pkmd_path, audit_dir = sys.argv[1:11]
build_rescue = build_rescue == "1"
sys.path.insert(0, script_dir)
import verify_phase2_parity as vpp

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_avb_info(img_path, label):
    info = subprocess.check_output([avbroot, "avb", "info", "-i", img_path], text=True)
    return vpp.parse_avb_info_text(info, label)

expected_pkmd_hex = open(pkmd_path, "rb").read().hex()

# Baseline from official OTA's single-root vbmeta, 6 kernel-coupled partitions, and full 36-partition payload manifest
orig_vb = parse_avb_info(os.path.join(orig_dir, "vbmeta.img"), "official/vbmeta.img")
if orig_vb["alg"] != "Sha256Rsa4096":
    raise SystemExit(f"ERROR: Unexpected official vbmeta algorithm: {orig_vb['alg']!r}")
vpp.assert_avb_zero_flags(orig_vb, "official/vbmeta.img")
print(
    f"  Official vbmeta baseline: alg={orig_vb['alg']}, ri={orig_vb['ri']}, ril={orig_vb['ril']}, "
    f"all_flags=0 ({len(orig_vb['all_flags'])} checked), descriptors={len(orig_vb['parts'])}"
)

check_parts = ["vbmeta", "boot", "dtbo", "init_boot", "vendor_kernel_boot", "system_dlkm", "vendor_dlkm"]
orig_part_meta = {p: parse_avb_info(os.path.join(orig_dir, f"{p}.img"), f"official/{p}.img") for p in check_parts}
orig_manifest = vpp.parse_ota_payload_manifest(ota_orig)

def audit_signed_ota(ota_path, label, is_root):
    sub = os.path.join(audit_dir, label)
    os.makedirs(sub, exist_ok=True)
    cmd = [avbroot, "ota", "extract", "--log-level", "warn", "-i", ota_path, "-d", sub]
    for p in check_parts:
        cmd += ["-p", p]
    subprocess.run(cmd, check=True)

    # 1. Dynamic single-root vbmeta comparison (fail-closed on all 13 flags + ril + pk)
    vb = parse_avb_info(os.path.join(sub, "vbmeta.img"), f"{label}/vbmeta.img")
    if vb["alg"] != orig_vb["alg"]:
        raise SystemExit(f"ERROR: {label} vbmeta algorithm mismatch: {vb['alg']} != {orig_vb['alg']}")
    if vb["ri"] != orig_vb["ri"]:
        raise SystemExit(f"ERROR: {label} vbmeta rollback_index mismatch! {vb['ri']} != official {orig_vb['ri']}")
    vpp.assert_avb_zero_flags(vb, f"{label}/vbmeta.img")
    if vb["pk"] != expected_pkmd_hex:
        raise SystemExit(f"ERROR: {label} vbmeta public_key != avb_pkmd.bin!")
    if vb["parts"] != orig_vb["parts"]:
        raise SystemExit(f"ERROR: {label} vbmeta descriptor set mismatch: {sorted(vb['parts'])} != {sorted(orig_vb['parts'])}")

    # 2. Fail-closed AVB metadata check across all 6 kernel-coupled AVB partitions
    for p in check_parts[1:]:
        pm = parse_avb_info(os.path.join(sub, f"{p}.img"), f"{label}/{p}.img")
        om = orig_part_meta[p]
        vpp.assert_avb_zero_flags(pm, f"{label}/{p}.img")
        if (pm["alg"], pm["ri"], pm["flags"], pm["ril"]) != (om["alg"], om["ri"], om["flags"], om["ril"]):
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
        part_summary = "6/6 staged kernel partitions"
    else:
        for p in check_parts[1:]:
            h_ota = sha256_file(os.path.join(sub, f"{p}.img"))
            h_orig = sha256_file(os.path.join(orig_dir, f"{p}.img"))
            if h_ota != h_orig:
                raise SystemExit(f"ERROR: {label} {p}.img != official stock {p}.img!")
        part_summary = "6/6 stock kernel partitions"

    # 4. Full 36-partition payload.bin manifest audit (all 23 Google ARB firmware partitions +
    #    untouched AVB partitions + max_timestamp/SPL + super dynamic group COW headroom)
    signed_manifest = vpp.parse_ota_payload_manifest(ota_path)
    m_res = vpp.audit_payload_manifest_pair(orig_manifest, signed_manifest, label=label, is_root=is_root)
    margins = ", ".join(f"{k}={v // (1024 * 1024)} MiB free" for k, v in m_res["group_margins"].items())
    print(
        f"  [OK] {label}: vbmeta ri={vb['ri']} ril={vb['ril']} all_flags=0 ({len(vb['all_flags'])}), "
        f"{len(vb['parts'])}/{len(orig_vb['parts'])} descriptors, {part_summary} BIT-FOR-BIT IDENTICAL; "
        f"payload {m_res['unchanged_partitions']}/{m_res['total_partitions']} unchanged (23/23 ARB firmware untouched), "
        f"super headroom: {margins or 'n/a'}"
    )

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
echo "  OTA Version       : ${OTA_VER}"
echo "  OTA Bootloader    : ${OTA_BOOTLOADER}"
echo "  OTA Baseband      : ${OTA_BASEBAND}"
echo "  KernelSU Version  : ${CI_KSU_VERSION} (Flash kernel OTA FIRST; only THEN adb install -r matching Manager APK!)"
if [[ "${BOOTLOADER_CHANGED}" -eq 1 || "${BASEBAND_CHANGED}" -eq 1 ]]; then
  echo ""
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
  if [[ "${BOOTLOADER_CHANGED}" -eq 1 ]]; then
    echo "!!! BOOTLOADER ARB VERSION CHANGED/UNVERIFIED: ${CURRENT_BOOTLOADER:-<unset>} -> ${OTA_BOOTLOADER}"
  fi
  if [[ "${BASEBAND_CHANGED}" -eq 1 ]]; then
    echo "!!! BASEBAND FIRMWARE VERSION CHANGED/UNVERIFIED: ${CURRENT_BASEBAND:-<unset>} -> ${OTA_BASEBAND}"
  fi
  echo "!!! (avbroot#598) After 1st sideload + desktop unlock + VAB merge"
  echo "!!! (fastboot getvar snapshot-update-status == none), you MUST sideload"
  echo "!!! this EXACT same signed OTA a 2nd time to align BOTH A/B slots!"
  echo "!!! Hardware ARB bricks are NOT recoverable even with OEM unlocking ON!"
  echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
fi
if [[ "${BASEBAND_UNCHECKED}" -eq 1 ]]; then
  echo ""
  echo "  [WARN] --current-baseband was not provided; verify device ro.boot.baseband == ${OTA_BASEBAND}"
  echo "         (if baseband changed, sideload this EXACT same signed OTA a 2nd time after VAB merge)."
fi
