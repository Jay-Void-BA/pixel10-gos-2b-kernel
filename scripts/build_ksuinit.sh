#!/usr/bin/env bash
# Build patched ksuinit-aarch64 from pinned tiann/KernelSU source so that
# CONFIG_MODULE_SIG_FORCE=y kernels load the untouched, RSA-4096-signed
# kernelsu.ko directly via init_module() without in-memory ELF modification
# or kallsyms/kptr_restrict fallback.

set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 <kernelsu_dir> <output_binary> [metadata_out_file]" >&2
  exit 1
fi

KSU_DIR="$(realpath "$1")"
OUT_BIN="$(realpath -m "$2")"
META_OUT="${3:-}"

# Pinned Rust toolchain proven in green builds (override via env if intentionally bumping)
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.100.1}"

# Prefer preinstalled Android NDK r29/r28/r27.
# NEVER fall back to NDK r30+ with --allow-multiple-definition on PID 1 (/init):
# NDK r30+ libc.a bundles rust_eh_personality and suppressing duplicate symbols
# risks PID 1 crash / Kernel Panic (panic = "abort").
NDK_HOME=""
NDK_TMP_DIR=""
cleanup_ndk_tmp() {
  if [[ -n "${NDK_TMP_DIR}" && -d "${NDK_TMP_DIR}" ]]; then
    rm -rf "${NDK_TMP_DIR}"
  fi
}
trap cleanup_ndk_tmp EXIT

is_supported_ndk_dir() {
  local d="$1"
  [[ -n "${d}" && -d "${d}" ]] || return 1
  local maj=""
  if [[ -f "${d}/source.properties" ]]; then
    maj="$(awk -F= '/^[[:space:]]*Pkg\.Revision[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); split($2, a, "."); print a[1]; exit}' "${d}/source.properties")"
  fi
  if [[ -z "${maj}" ]]; then
    local bn
    bn="$(basename "${d}")"
    if [[ "${bn}" =~ ^android-ndk-r([0-9]+) ]]; then
      maj="${BASH_REMATCH[1]}"
    else
      maj="$(printf '%s' "${bn}" | cut -d. -f1)"
    fi
  fi
  [[ "${maj}" == "29" || "${maj}" == "28" || "${maj}" == "27" ]]
}

for major in 29 28 27; do
  cand="$(find /usr/local/lib/android/sdk/ndk -maxdepth 1 -mindepth 1 -type d -name "${major}.*" 2>/dev/null | sort -V | tail -n 1 || true)"
  if is_supported_ndk_dir "${cand}"; then
    NDK_HOME="${cand}"
    break
  fi
done

if [[ -z "${NDK_HOME}" ]]; then
  for env_cand in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_NDK_LATEST_HOME:-}"; do
    if is_supported_ndk_dir "${env_cand}"; then
      NDK_HOME="${env_cand}"
      break
    fi
  done
fi

# Optional verified-SHA256 fallback if future GitHub runners drop preinstalled NDK r27-r29
if [[ -z "${NDK_HOME}" ]]; then
  if [[ -n "${NDK_FALLBACK_URL:-}" && -n "${NDK_FALLBACK_SHA256:-}" ]]; then
    if [[ ! "${NDK_FALLBACK_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "ERROR: NDK_FALLBACK_SHA256 must be a valid 64-char SHA-256 hex digest" >&2
      exit 1
    fi
    NDK_TMP_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/ndk-fallback.XXXXXX")"
    NDK_ZIP="${NDK_TMP_DIR}/ndk.zip"
    echo "Preinstalled NDK r27-r29 not found; downloading verified fallback NDK..."
    curl -fsSL -o "${NDK_ZIP}" "${NDK_FALLBACK_URL}"
    echo "${NDK_FALLBACK_SHA256}  ${NDK_ZIP}" | sha256sum -c -
    unzip -q "${NDK_ZIP}" -d "${NDK_TMP_DIR}"
    rm -f "${NDK_ZIP}"
    NDK_HOME="$(find "${NDK_TMP_DIR}" -maxdepth 1 -mindepth 1 -type d -name 'android-ndk-*' | head -n 1 || true)"
  fi
fi

if [[ -z "${NDK_HOME}" ]] || ! is_supported_ndk_dir "${NDK_HOME}"; then
  echo "ERROR: Supported Android NDK (r27/r28/r29) not found on runner (got NDK_HOME=${NDK_HOME:-unset})." >&2
  echo "Refusing to link PID 1 ksuinit with NDK r30+ --allow-multiple-definition." >&2
  echo "Set verified NDK_FALLBACK_URL + NDK_FALLBACK_SHA256 or restore NDK r29." >&2
  exit 1
fi

NDK_VERSION="$(basename "${NDK_HOME}")"
echo "Using Android NDK: ${NDK_HOME} (version=${NDK_VERSION})"

LIB_RS="${KSU_DIR}/userspace/ksuinit/src/lib.rs"
python3 - "${LIB_RS}" <<'PY'
import re
import sys

path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
old = """pub fn load_module(data: &[u8], params: &CStr) -> Result<()> {
    load_module_with_resolver(data, params, resolve_kallsyms)
}"""
new = """pub fn load_module(data: &[u8], params: &CStr) -> Result<()> {
    // Under CONFIG_MODULE_SIG_FORCE=y, any in-memory ELF modification invalidates
    // the PKCS#7 signature. Load the untouched signed buffer directly; on error,
    // propagate the true kernel errno so init.rs logs it and still execs /init.real.
    init_module(data, params)
        .context("Direct init_module() failed on signed kernelsu.ko (CONFIG_MODULE_SIG_FORCE=y)")
}"""
if new not in txt:
    if old not in txt:
        raise SystemExit("ERROR: Expected load_module() block not found in ksuinit/src/lib.rs")
    txt = txt.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(txt)

# Hard-assert load_module() does NOT invoke load_module_with_resolver
m = re.search(r"pub fn load_module\([^)]*\)\s*->\s*Result<\(\)>\s*\{.*?\n\}", txt, re.S)
if not m or "load_module_with_resolver" in m.group(0):
    raise SystemExit("ERROR: ksuinit load_module() still references load_module_with_resolver!")
PY

grep -q 'Direct init_module() failed on signed kernelsu.ko' "${LIB_RS}"

echo "Installing pinned Rust toolchain: ${RUST_TOOLCHAIN}"
rustup toolchain install "${RUST_TOOLCHAIN}" --profile minimal
rustup target add --toolchain "${RUST_TOOLCHAIN}" aarch64-linux-android
RUSTC_VERSION="$(rustc "+${RUST_TOOLCHAIN}" --version)"
echo "Active rustc: ${RUSTC_VERSION}"

cd "${KSU_DIR}"
export ANDROID_NDK_HOME="${NDK_HOME}"
# shellcheck disable=SC1091
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26

CLANG_PATH="${CLANG_PATH:-}"
if [[ -z "${CLANG_PATH}" || ! -x "${CLANG_PATH}" ]]; then
  echo "ERROR: CLANG_PATH not exported or executable after setup-rust-build.sh" >&2
  exit 1
fi

BUILTINS="$("${CLANG_PATH}" --print-resource-dir)/lib/linux/libclang_rt.builtins-aarch64-android.a"
if [[ ! -f "${BUILTINS}" ]]; then
  echo "ERROR: Missing clang builtins at ${BUILTINS}" >&2
  exit 1
fi

export RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wno-unused-command-line-argument -C link-arg=${BUILTINS}"
cargo "+${RUST_TOOLCHAIN}" build --locked --package ksuinit --target=aarch64-linux-android --release

BIN_PATH="${KSU_DIR}/target/aarch64-linux-android/release/ksuinit"
if [[ ! -s "${BIN_PATH}" ]]; then
  echo "ERROR: Built ksuinit binary missing at ${BIN_PATH}" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT_BIN}")"
cp -f "${BIN_PATH}" "${OUT_BIN}"
chmod +x "${OUT_BIN}"

echo "=== Built ksuinit-aarch64 ==="
file "${OUT_BIN}"
ls -lh "${OUT_BIN}"
if ! file "${OUT_BIN}" | grep -q 'ARM aarch64.*statically linked'; then
  echo "ERROR: ksuinit-aarch64 is not a statically linked ARM aarch64 ELF!" >&2
  exit 1
fi

# Verify via readelf -l: zero INTERP segment, every PT_LOAD alignment >= 0x4000,
# and ELF congruence (p_vaddr - p_offset) % p_align == 0 (4K & 16K page safe)
python3 - "${OUT_BIN}" <<'PY'
import subprocess, sys

out = subprocess.check_output(["readelf", "-lW", sys.argv[1]], text=True)
has_interp = False
load_aligns = []
bad_congruence = []
for line in out.splitlines():
    s = line.strip()
    if s.startswith("INTERP "):
        has_interp = True
    elif s.startswith("LOAD "):
        toks = s.split()
        p_offset = int(toks[1], 0)
        p_vaddr = int(toks[2], 0)
        align = int(toks[-1], 0)
        load_aligns.append(align)
        if align > 0 and (p_vaddr - p_offset) % align != 0:
            bad_congruence.append((hex(p_offset), hex(p_vaddr), hex(align)))

if has_interp:
    raise SystemExit("ERROR: ksuinit-aarch64 unexpectedly contains an INTERP segment!")
if not load_aligns:
    raise SystemExit("ERROR: No PT_LOAD segments found in ksuinit-aarch64!")
bad = [hex(a) for a in load_aligns if a < 0x4000]
if bad:
    raise SystemExit(f"ERROR: ksuinit-aarch64 PT_LOAD alignment < 0x4000: {bad}")
if bad_congruence:
    raise SystemExit(f"ERROR: ksuinit-aarch64 PT_LOAD offset/vaddr not congruent mod align: {bad_congruence}")
print(f"  [OK] readelf -lW verified: INTERP=none, PT_LOAD alignments={[hex(a) for a in load_aligns]} (congruent)")
PY

if [[ -n "${META_OUT}" ]]; then
  mkdir -p "$(dirname "${META_OUT}")"
  cat > "${META_OUT}" <<EOF
rust_toolchain=${RUST_TOOLCHAIN}
rustc_version=${RUSTC_VERSION}
ndk_version=${NDK_VERSION}
EOF
fi
