#!/usr/bin/env bash
# Build patched ksuinit-aarch64 from pinned tiann/KernelSU source so that
# CONFIG_MODULE_SIG_FORCE=y kernels load the untouched, RSA-4096-signed
# kernelsu.ko directly via init_module() without in-memory ELF modification.

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <kernelsu_dir> <output_binary>" >&2
  exit 1
fi

KSU_DIR="$(realpath "$1")"
OUT_BIN="$(realpath -m "$2")"

# Prefer NDK r29/r28/r27 (NDK r30+ libc.a bundles rust_eh_personality causing duplicate symbol)
NDK_HOME=""
for major in 29 28 27; do
  cand="$(find /usr/local/lib/android/sdk/ndk -maxdepth 1 -mindepth 1 -type d -name "${major}.*" 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -n "${cand}" && -d "${cand}" ]]; then
    NDK_HOME="${cand}"
    break
  fi
done
if [[ -z "${NDK_HOME}" ]]; then
  NDK_HOME="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}"
fi
if [[ -z "${NDK_HOME}" || ! -d "${NDK_HOME}" ]]; then
  NDK_HOME="$(find /usr/local/lib/android/sdk/ndk -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [[ -z "${NDK_HOME}" || ! -d "${NDK_HOME}" ]]; then
  echo "ERROR: Android NDK not found on runner" >&2
  exit 1
fi
echo "Using Android NDK: ${NDK_HOME}"
NDK_MAJOR="$(basename "${NDK_HOME}" | cut -d. -f1)"

LIB_RS="${KSU_DIR}/userspace/ksuinit/src/lib.rs"
python3 - "${LIB_RS}" <<'PY'
import sys

path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
old = """pub fn load_module(data: &[u8], params: &CStr) -> Result<()> {
    load_module_with_resolver(data, params, resolve_kallsyms)
}"""
new = """pub fn load_module(data: &[u8], params: &CStr) -> Result<()> {
    // Try loading the unmodified signed ELF buffer directly first so kernels
    // with CONFIG_MODULE_SIG_FORCE=y verify its PKCS#7 signature intact.
    match init_module(data, params) {
        Ok(()) => {
            log::info!("Loaded signed module directly via init_module");
            return Ok(());
        }
        Err(e) => {
            log::warn!("Direct init_module failed ({e:?}), falling back to kallsyms resolver");
        }
    }
    load_module_with_resolver(data, params, resolve_kallsyms)
}"""
if new not in txt:
    if old not in txt:
        raise SystemExit("ERROR: Expected load_module() block not found in ksuinit/src/lib.rs")
    txt = txt.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(txt)
PY

grep -q 'Loaded signed module directly via init_module' "${LIB_RS}"

rustup update stable
rustup target add aarch64-linux-android

cd "${KSU_DIR}"
export ANDROID_NDK_HOME="${NDK_HOME}"
# shellcheck disable=SC1091
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26

BUILTINS="$("${CLANG_PATH}" --print-resource-dir)/lib/linux/libclang_rt.builtins-aarch64-android.a"
if [[ ! -f "${BUILTINS}" ]]; then
  echo "ERROR: Missing clang builtins at ${BUILTINS}" >&2
  exit 1
fi

EXTRA_LINK_ARGS=""
if [[ "${NDK_MAJOR}" =~ ^[0-9]+$ ]] && (( NDK_MAJOR >= 30 )); then
  EXTRA_LINK_ARGS="-C link-arg=-Wl,--allow-multiple-definition"
fi
export RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wno-unused-command-line-argument -C link-arg=${BUILTINS} ${EXTRA_LINK_ARGS}"
cargo build --package ksuinit --target=aarch64-linux-android --release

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
