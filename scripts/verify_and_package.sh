#!/usr/bin/env bash
# Hard-assert build outputs, kernel hardening config, true OpenSSL CMS PKCS#7
# cryptographic module signatures, embedded signing_key.x509 homogeneity,
# single RANDSTRUCT vermagic seed across all flat .ko, Pixel 10 partition size
# ceilings, zero kernelsu.ko leakage into raw Kleaf images, zero private-key
# leakage, and generate KSU_SYMBOL_AUDIT.txt + BUILD_INFO.txt + SHA256SUMS.txt.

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

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

echo "=== 1. Assert required Kleaf outputs exist ==="
# Consumed Phase 2 artifacts (raw Kleaf boot/vendor_kernel_boot/system_dlkm/vendor_dlkm
# are verified for zero kernelsu.ko leak only and NOT published — GrapheneOS build_dist.sh
# explicitly signs ONLY flat out/muzel/dist/*.ko, never raw Kleaf images).
STAGE_FILES=(
  "Image.lz4"
  "dtb.img"
  "dtbo.img"
  "kernelsu.ko"
)
RAW_LEAK_CHECK_IMGS=(
  "boot.img"
  "vendor_kernel_boot.img"
  "system_dlkm.img"
  "vendor_dlkm.img"
)
for f in "${STAGE_FILES[@]}" "${RAW_LEAK_CHECK_IMGS[@]}"; do
  if [[ ! -s "${DIST_DIR}/${f}" ]]; then
    echo "ERROR: Required build output missing or empty: ${DIST_DIR}/${f}" >&2
    ls -la "${DIST_DIR}" >&2
    exit 1
  fi
done

echo "=== 2. Hard-assert GrapheneOS kernel .config hardening & KernelSU LKM settings ==="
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
  'CONFIG_MODULE_SIG_KEY_TYPE_RSA=y'
  'CONFIG_RANDSTRUCT_FULL=y'
  'CONFIG_CFI=y'
  'CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y'
  'CONFIG_KASAN_HW_TAGS=y'
  'CONFIG_ARM64_MTE=y'
  'CONFIG_ARM64_PTR_AUTH=y'
  'CONFIG_ARM64_PTR_AUTH_KERNEL=y'
  'CONFIG_ARM64_BTI=y'
  'CONFIG_ARM64_BTI_KERNEL=y'
  'CONFIG_INIT_ON_FREE_DEFAULT_ON=y'
  'CONFIG_INIT_STACK_ALL_ZERO=y'
  'CONFIG_SLAB_FREELIST_HARDENED=y'
  'CONFIG_FORTIFY_SOURCE=y'
  'CONFIG_HARDENED_USERCOPY=y'
  'CONFIG_HARDENED_USERCOPY_DEFAULT_ON=y'
  'CONFIG_RANDOMIZE_BASE=y'
  'CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y'
  'CONFIG_STRICT_KERNEL_RWX=y'
  'CONFIG_SECCOMP_FILTER=y'
  'CONFIG_SECURITY_SELINUX=y'
  'CONFIG_SECURITY_LOCKDOWN_LSM=y'
  'CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y'
  'CONFIG_RUST=y'
  'CONFIG_ANDROID_BINDER_IPC_RUST=m'
  'CONFIG_LOCALVERSION="-4k"'
)
for cfg in "${REQUIRED_CONFIGS[@]}"; do
  if ! grep -Fxq "${cfg}" "${MUZEL_CONFIG}"; then
    echo "ERROR: Required kernel config assertion failed: ${cfg}" >&2
    exit 1
  fi
  echo "  [OK] ${cfg}"
done

echo "=== 3. Verify signing_key.x509 (RSA-4096 + SHA-256) and Image.lz4 embedded cert ==="
SIGN_CERT="${GKI_OUT}/certs/signing_key.x509"
if [[ ! -s "${SIGN_CERT}" ]]; then
  echo "ERROR: Missing public module signing cert at ${SIGN_CERT}" >&2
  exit 1
fi

CERT_DER="${WORK_TMP}/signing_key.der"
CERT_PEM="${WORK_TMP}/signing_key.pem"
if grep -q "BEGIN CERTIFICATE" "${SIGN_CERT}" 2>/dev/null; then
  cp -f "${SIGN_CERT}" "${CERT_PEM}"
  openssl x509 -inform PEM -in "${CERT_PEM}" -outform DER -out "${CERT_DER}"
else
  cp -f "${SIGN_CERT}" "${CERT_DER}"
  openssl x509 -inform DER -in "${CERT_DER}" -outform PEM -out "${CERT_PEM}"
fi

CERT_TEXT="$(openssl x509 -in "${CERT_PEM}" -noout -text)"
if ! grep -q "Public-Key: (4096 bit)" <<< "${CERT_TEXT}"; then
  echo "ERROR: signing_key.x509 is NOT 4096-bit RSA!" >&2
  echo "${CERT_TEXT}" >&2
  exit 1
fi
if ! grep -q "Signature Algorithm: sha256WithRSAEncryption" <<< "${CERT_TEXT}"; then
  echo "ERROR: signing_key.x509 is NOT sha256WithRSAEncryption!" >&2
  echo "${CERT_TEXT}" >&2
  exit 1
fi
echo "  [OK] signing_key.x509 verified: RSA-4096 + sha256WithRSAEncryption"

KERNEL_BANNER="$(python3 - "${DIST_DIR}/Image.lz4" "${CERT_DER}" <<'PY'
import re, subprocess, sys

img_lz4, cert_der_path = sys.argv[1], sys.argv[2]
raw = subprocess.check_output(["lz4", "-d", "-c", img_lz4])
cert_der = open(cert_der_path, "rb").read()
cnt = raw.count(cert_der)
if cnt != 1:
    raise SystemExit(f"ERROR: Expected signing_key.x509 DER once inside Image.lz4, found {cnt}!")

m = re.search(rb"Linux version 6\.\d+[^\x00\n]{10,250}", raw)
if not m:
    raise SystemExit("ERROR: Failed to locate Linux 6.x banner in Image.lz4")
print(m.group(0).decode("utf-8", "replace"))
PY
)"
echo "  [OK] signing_key.x509 DER confirmed embedded (count=1) inside Image.lz4"
echo "  Banner: ${KERNEL_BANNER}"
KERNEL_RELEASE="$(awk '{print $3}' <<< "${KERNEL_BANNER}")"
echo "  Release: ${KERNEL_RELEASE}"
if [[ "${KERNEL_RELEASE}" != *"-muzel-4k" ]]; then
  echo "ERROR: Unexpected kernel release suffix (expected *-muzel-4k): ${KERNEL_RELEASE}" >&2
  exit 1
fi

echo "=== 4. Full OpenSSL CMS PKCS#7 verification + single RANDSTRUCT vermagic across ALL flat .ko ==="
VERMAGIC="$(python3 - "${DIST_DIR}" "${CERT_PEM}" "${KERNEL_RELEASE}" "${WORK_TMP}" "${EXPECTED_KSU_VERSION}" <<'PY'
import concurrent.futures
import glob
import os
import re
import struct
import subprocess
import sys

dist_dir, cert_pem, expected_release, work_tmp, expected_ksu_ver = sys.argv[1:6]
sig_marker = b"~Module signature appended~\n"
kos = sorted(glob.glob(os.path.join(dist_dir, "*.ko")))
if len(kos) < 100:
    raise SystemExit(f"ERROR: Unexpectedly low .ko count in dist: {len(kos)}")

# Verify kernelsu.ko modinfo & compiled KSU_VERSION banner strictly first
ksu_ko = os.path.join(dist_dir, "kernelsu.ko")
ksu_data = open(ksu_ko, "rb").read()
ksu_markers = ksu_data.count(sig_marker)
if ksu_markers != 1:
    raise SystemExit(f"ERROR: kernelsu.ko expected exactly 1 signature marker, found {ksu_markers}!")
expected_banner = f"welcome to KernelSU version {expected_ksu_ver},".encode("ascii")
if expected_banner not in ksu_data:
    raise SystemExit(
        f"ERROR: kernelsu.ko does NOT contain expected compiled version banner {expected_banner!r}!"
    )

modinfo = subprocess.check_output(["modinfo", ksu_ko], text=True)
sig_id = sig_hashalgo = None
for line in modinfo.splitlines():
    if line.startswith("sig_id:"):
        sig_id = line.split(":", 1)[1].strip()
    elif line.startswith("sig_hashalgo:"):
        sig_hashalgo = line.split(":", 1)[1].strip()
if sig_id != "PKCS#7" or sig_hashalgo != "sha256":
    raise SystemExit(f"ERROR: kernelsu.ko modinfo invalid: sig_id={sig_id!r}, sig_hashalgo={sig_hashalgo!r}")

def verify_one(idx_and_path):
    idx, ko_path = idx_and_path
    name = os.path.basename(ko_path)
    data = open(ko_path, "rb").read()
    if not data.startswith(b"\x7fELF"):
        return name, None, "not an ELF binary"
    if not data.endswith(sig_marker):
        return name, None, "missing ~Module signature appended~ trailer"
    mc = data.count(sig_marker)
    # Official GrapheneOS build_dist.sh signs all flat .ko on top of GKI system_dlkm
    # modules (producing marker_count=3 for 69 GKI modules and 1 for device/kernelsu.ko).
    if not (1 <= mc <= 3):
        return name, None, f"unexpected marker_count={mc}"
    hdr_start = len(data) - len(sig_marker) - 12
    if hdr_start <= 0:
        return name, None, "truncated module_signature header"
    _, _, id_type, _, _, sig_len = struct.unpack(">BBBBB3xI", data[hdr_start : hdr_start + 12])
    if id_type != 2:
        return name, None, f"unexpected sig id_type={id_type} (expected 2=PKCS#7)"
    if sig_len <= 0 or hdr_start - sig_len <= 0:
        return name, None, f"invalid sig_len={sig_len}"

    sig_der = data[hdr_start - sig_len : hdr_start]
    # Assert SHA-256 digest OID present and SHA-1 digest OID absent in every module PKCS#7 CMS
    if b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01" not in sig_der:
        return name, None, "PKCS#7 CMS signature missing SHA-256 digest OID"
    if b"\x06\x05\x2b\x0e\x03\x02\x1a" in sig_der:
        return name, None, "PKCS#7 CMS signature contains forbidden SHA-1 OID"
    payload = data[: hdr_start - sig_len]
    p_file = os.path.join(work_tmp, f"p_{idx}.bin")
    s_file = os.path.join(work_tmp, f"s_{idx}.der")
    try:
        with open(p_file, "wb") as fp:
            fp.write(payload)
        with open(s_file, "wb") as fs:
            fs.write(sig_der)
        res = subprocess.run(
            [
                "openssl", "cms", "-verify",
                "-inform", "DER",
                "-in", s_file,
                "-content", p_file,
                "-binary", "-nointern",
                "-certfile", cert_pem,
                "-noverify", "-purpose", "any",
                "-out", "/dev/null",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return name, None, f"OpenSSL CMS verify failed (rc={res.returncode}): {res.stderr.strip()}"
    finally:
        for tmp in (p_file, s_file):
            if os.path.exists(tmp):
                os.remove(tmp)

    m_vm = re.search(rb"\x00vermagic=([^\x00]+)\x00", payload)
    if not m_vm:
        return name, None, "missing vermagic in .modinfo"
    vm = m_vm.group(1).decode("utf-8", "replace")
    return name, vm, None

failures = []
vermagics = set()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    for name, vm, err in ex.map(verify_one, enumerate(kos)):
        if err:
            failures.append((name, err))
        else:
            vermagics.add(vm)

if failures:
    for name, err in failures[:20]:
        print(f"  [FAIL] {name}: {err}", file=sys.stderr)
    raise SystemExit(f"ERROR: {len(failures)}/{len(kos)} flat .ko module(s) failed verification!")

if len(vermagics) != 1:
    raise SystemExit(f"ERROR: Expected 1 unified vermagic across all {len(kos)} .ko, found {len(vermagics)}: {sorted(vermagics)}")

sole_vm = next(iter(vermagics))
if not sole_vm.startswith(expected_release + " "):
    raise SystemExit(f"ERROR: vermagic '{sole_vm}' does not match kernel release '{expected_release}'")
if "RANDSTRUCT_" not in sole_vm:
    raise SystemExit(f"ERROR: vermagic missing RANDSTRUCT seed: '{sole_vm}'")

# Assert rust_binder.ko exists and is listed in system_dlkm.modules.load
rust_binder = os.path.join(dist_dir, "rust_binder.ko")
if not os.path.isfile(rust_binder):
    raise SystemExit("ERROR: rust_binder.ko missing in out/muzel/dist!")
s_load = os.path.join(dist_dir, "system_dlkm.modules.load")
if not os.path.isfile(s_load) or "rust_binder.ko" not in open(s_load, encoding="utf-8").read():
    raise SystemExit("ERROR: rust_binder.ko not listed in system_dlkm.modules.load!")

print(f"  [OK] ALL {len(kos)}/{len(kos)} flat .ko passed OpenSSL CMS PKCS#7 verification!", file=sys.stderr)
print(f"  [OK] kernelsu.ko marker_count=1, rust_binder.ko present & in system_dlkm.modules.load", file=sys.stderr)
print(f"  [OK] Unified RANDSTRUCT vermagic: {sole_vm}", file=sys.stderr)
print(sole_vm)
PY
)"

echo "=== 5. Assert zero kernelsu.ko leak into raw Kleaf images & enforce Pixel 10 size ceilings ==="
python3 - "${DIST_DIR}" "${KSUINIT_BIN}" "${WORK_TMP}" <<'PY'
import os, struct, subprocess, sys

dist_dir, ksuinit_bin, work_tmp = sys.argv[1:4]

# 5a. Ensure kernelsu.ko is NOT listed in any Kleaf modules.load
for mf in ("system_dlkm.modules.load", "vendor_dlkm.modules.load", "vendor_kernel_boot.modules.load"):
    p = os.path.join(dist_dir, mf)
    if os.path.isfile(p) and "kernelsu.ko" in open(p, encoding="utf-8", errors="replace").read():
        raise SystemExit(f"ERROR: kernelsu.ko leaked into {mf}!")

# 5b. Unsparse (if sparse) raw Kleaf system_dlkm.img and assert zero kernelsu.ko.
# Note: Raw Kleaf vendor_dlkm.img is intentionally NOT published (GrapheneOS
# build_dist.sh never signs out-of-tree modules inside raw Kleaf .img, and Kleaf
# automatically places leftover LGA_MODULE_OUTS including kernelsu.ko inside its
# unused vendor_dlkm.img). Phase 2 instead repacks official GrapheneOS
# vendor_dlkm.img (110 official modules, zero kernelsu.ko), and step 5a above
# already asserts vendor_dlkm.modules.load excludes kernelsu.ko.
SPARSE_MAGIC = b"\x3a\xff\x26\xed"
for img_name in ("system_dlkm.img",):
    img_path = os.path.join(dist_dir, img_name)
    with open(img_path, "rb") as fh:
        hdr = fh.read(4)
    scan_path = img_path
    if hdr == SPARSE_MAGIC:
        raw_out = os.path.join(work_tmp, f"raw_{img_name}")
        subprocess.run(["simg2img", img_path, raw_out], check=True)
        scan_path = raw_out
    with open(scan_path, "rb") as fh:
        raw_bytes = fh.read()
    if b"kernelsu.ko" in raw_bytes:
        raise SystemExit(f"ERROR: kernelsu.ko leaked inside raw Kleaf {img_name}!")
    if scan_path != img_path and os.path.exists(scan_path):
        os.remove(scan_path)

# 5c. Check vendor_kernel_boot.img (VNDRBOOT v4 ramdisk) contains zero kernelsu.ko
vkb_path = os.path.join(dist_dir, "vendor_kernel_boot.img")
vkb = open(vkb_path, "rb").read()
if not vkb.startswith(b"VNDRBOOT"):
    raise SystemExit("ERROR: vendor_kernel_boot.img missing VNDRBOOT header!")
if b"kernelsu.ko" in vkb:
    raise SystemExit("ERROR: kernelsu.ko string found in vendor_kernel_boot.img!")
# Parse v4 vendor boot header (header_size sits at byte offset 2096)
hdr_ver, page_size = struct.unpack_from("<II", vkb, 8)
if hdr_ver == 4:
    ramdisk_size = struct.unpack_from("<I", vkb, 24)[0]
    header_size = struct.unpack_from("<I", vkb, 2096)[0]
    ramdisk_off = ((header_size + page_size - 1) // page_size) * page_size
    ramdisk = vkb[ramdisk_off : ramdisk_off + ramdisk_size]
    if ramdisk[:4] in (b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18"):
        dec = subprocess.check_output(["lz4", "-d", "-c"], input=ramdisk)
        if b"kernelsu.ko" in dec:
            raise SystemExit("ERROR: kernelsu.ko leaked inside vendor_kernel_boot.img ramdisk!")
print("  [OK] Zero kernelsu.ko leak across *.modules.load, system_dlkm.img & vendor_kernel_boot.img ramdisk")

# 5d. Enforce Pixel 10 (frankel) empirical partition size ceilings (leaving AVB footer headroom)
# Actual frankel partitions: boot=64 MiB, dtbo=16 MiB, vendor_kernel_boot=64 MiB, init_boot=8 MiB
MiB = 1024 * 1024
limits = [
    ("Image.lz4", os.path.join(dist_dir, "Image.lz4"), 56 * MiB),
    ("dtbo.img", os.path.join(dist_dir, "dtbo.img"), 15 * MiB),
    ("dtb.img", os.path.join(dist_dir, "dtb.img"), 8 * MiB),
]
for label, path, max_b in limits:
    sz = os.path.getsize(path)
    if sz > max_b:
        raise SystemExit(f"ERROR: {label} size ({sz} B) exceeds Pixel 10 safety ceiling ({max_b} B)!")
    print(f"  [OK] {label}: {sz:,} B <= {max_b:,} B ceiling")

ksu_pair_sz = os.path.getsize(os.path.join(dist_dir, "kernelsu.ko")) + os.path.getsize(ksuinit_bin)
if ksu_pair_sz > 4 * MiB:
    raise SystemExit(f"ERROR: kernelsu.ko + ksuinit-aarch64 ({ksu_pair_sz} B) exceeds 4 MiB init_boot headroom!")
print(f"  [OK] kernelsu.ko + ksuinit-aarch64: {ksu_pair_sz:,} B <= {4 * MiB:,} B init_boot headroom")
PY

echo "=== 6. Generate KSU_SYMBOL_AUDIT.txt (nm -u vs newly exported symbols) ==="
python3 - "${DIST_DIR}/kernelsu.ko" "${KSU_ADDED_EXPORTS_FILE:-}" "${OUT_DIR}/KSU_SYMBOL_AUDIT.txt" <<'PY'
import os, subprocess, sys

ksu_ko, added_file, out_path = sys.argv[1:4]
nm_out = subprocess.check_output(["nm", "-u", ksu_ko], text=True)
undef = sorted({
    line.strip().split()[1]
    for line in nm_out.splitlines()
    if len(line.strip().split()) == 2 and line.strip().split()[0] == "U"
})
undef_set = set(undef)

lines = [f"kernelsu_ko_undefined_count={len(undef)}"]
if added_file and os.path.isfile(added_file):
    added = sorted({
        l.strip() for l in open(added_file, encoding="utf-8") if l.strip()
    })
    used = sorted(s for s in added if s in undef_set)
    unused = sorted(s for s in added if s not in undef_set)
    lines.append(f"newly_exported_count={len(added)}")
    lines.append(f"used_custom_exports_count={len(used)}")
    lines.append(f"unused_custom_exports_count={len(unused)}")
    lines.append("")
    lines.append("[used_custom_exports]")
    lines.extend(used)
    lines.append("")
    lines.append("[unused_custom_exports]")
    lines.extend(unused if unused else ["(none)"])
else:
    lines.append("newly_exported_count=unknown (KSU_ADDED_EXPORTS_FILE not provided)")

open(out_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(open(out_path, encoding="utf-8").read())
PY

echo "=== 7. Stage consumed Phase 2 artifacts (public cert only; NEVER signing_key.pem) ==="
for f in "${STAGE_FILES[@]}"; do
  cp -f "${DIST_DIR}/${f}" "${OUT_DIR}/${f}"
done
cp -f "${KSUINIT_BIN}" "${OUT_DIR}/ksuinit-aarch64"
chmod +x "${OUT_DIR}/ksuinit-aarch64"
cp -f "${MUZEL_CONFIG}" "${OUT_DIR}/muzel.config"
cp -f "${CERT_DER}" "${OUT_DIR}/signing_key.x509"

# Pack all flat signed modules + module metadata + insmod configs for Phase 2 offline assembly
MOD_STAGE="${WORK_TMP}/mod_stage"
mkdir -p "${MOD_STAGE}/modules" "${MOD_STAGE}/meta"
cp -f "${DIST_DIR}"/*.ko "${MOD_STAGE}/modules/"
for meta in \
  'modules.load' \
  'system_dlkm.modules.load' \
  'system_dlkm.modules.blocklist' \
  'vendor_dlkm.modules.load' \
  'vendor_dlkm.modules.blocklist' \
  'vendor_kernel_boot.modules.load' \
  'init.insmod.*.cfg'; do
  find "${DIST_DIR}" -maxdepth 1 -type f -name "${meta}" -exec cp -f {} "${MOD_STAGE}/meta/" \;
done
tar -C "${MOD_STAGE}" -cf - modules meta | zstd -T"${ZSTD_NBTHREADS:-0}" -9 -o "${OUT_DIR}/signed-modules.tar.zst"

# Hard-assert ZERO private key material in output directory (avoid find|grep -q SIGPIPE)
if [[ -n "$(find "${OUT_DIR}" \( -name '*.pem' -o -name '*.key' -o -name '*.pk8' \) -print -quit)" ]]; then
  echo "ERROR: Private key file leaked into ${OUT_DIR}!" >&2
  exit 1
fi

COMMON_SHA="$(git -C "${KERNEL_PIXEL_DIR}/common" rev-parse HEAD 2>/dev/null || echo unknown)"
RUST_TOOLCHAIN_META="unknown"
RUSTC_VERSION_META="unknown"
NDK_VERSION_META="unknown"
if [[ -n "${KSU_META_FILE:-}" && -f "${KSU_META_FILE}" ]]; then
  RUST_TOOLCHAIN_META="$(grep '^rust_toolchain=' "${KSU_META_FILE}" | cut -d= -f2- || echo unknown)"
  RUSTC_VERSION_META="$(grep '^rustc_version=' "${KSU_META_FILE}" | cut -d= -f2- || echo unknown)"
  NDK_VERSION_META="$(grep '^ndk_version=' "${KSU_META_FILE}" | cut -d= -f2- || echo unknown)"
fi

OFFICIAL_IMG_SHA="${OFFICIAL_IMAGE_LZ4_SHA256:-unknown}"
if [[ "${OFFICIAL_IMG_SHA}" != "unknown" && ! "${OFFICIAL_IMG_SHA}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "ERROR: Malformed OFFICIAL_IMAGE_LZ4_SHA256: ${OFFICIAL_IMG_SHA}" >&2
  exit 1
fi

# Evaluate all command substitutions outside heredoc so `set -e` catches failures
SIGNING_CERT_SHA256="$(sha256sum "${OUT_DIR}/signing_key.x509" | awk '{print $1}')"
CI_IMAGE_LZ4_SHA256="$(sha256sum "${OUT_DIR}/Image.lz4" | awk '{print $1}')"
FLAT_KO_COUNT="$(find "${DIST_DIR}" -maxdepth 1 -name '*.ko' | wc -l | tr -d ' ')"
IMAGE_LZ4_BYTES="$(wc -c < "${OUT_DIR}/Image.lz4" | tr -d ' ')"
DTBO_BYTES="$(wc -c < "${OUT_DIR}/dtbo.img" | tr -d ' ')"
DTB_BYTES="$(wc -c < "${OUT_DIR}/dtb.img" | tr -d ' ')"
KERNELSU_KO_BYTES="$(wc -c < "${OUT_DIR}/kernelsu.ko" | tr -d ' ')"
KSUINIT_BYTES="$(wc -c < "${OUT_DIR}/ksuinit-aarch64" | tr -d ' ')"
SIGNED_MODULES_BYTES="$(wc -c < "${OUT_DIR}/signed-modules.tar.zst" | tr -d ' ')"

cat > "${OUT_DIR}/BUILD_INFO.txt" <<EOF
frankel_stable=${FRANKEL_STABLE:-unknown}
prebuilt_kernel_rev=${PREBUILT_KERNEL_REV:-unknown}
official_image_lz4_sha256=${OFFICIAL_IMG_SHA}
kernel_pixel_tag=${KERNEL_PIXEL_TAG:-unknown}
kernel_pixel_sha=${KERNEL_PIXEL_SHA:-unknown}
common_sha=${COMMON_SHA}
ksu_sha=${KSU_SHA:-unknown}
ksu_version=${EXPECTED_KSU_VERSION}
rust_toolchain=${RUST_TOOLCHAIN_META}
rustc_version=${RUSTC_VERSION_META}
ndk_version=${NDK_VERSION_META}
kernel_release=${KERNEL_RELEASE}
vermagic=${VERMAGIC}
kernel_banner=${KERNEL_BANNER}
ci_image_lz4_sha256=${CI_IMAGE_LZ4_SHA256}
signing_cert_sha256=${SIGNING_CERT_SHA256}
flat_ko_count=${FLAT_KO_COUNT}
image_lz4_bytes=${IMAGE_LZ4_BYTES}
dtbo_bytes=${DTBO_BYTES}
dtb_bytes=${DTB_BYTES}
kernelsu_ko_bytes=${KERNELSU_KO_BYTES}
ksuinit_bytes=${KSUINIT_BYTES}
signed_modules_bytes=${SIGNED_MODULES_BYTES}
EOF

echo "=== 8. Generate SHA256SUMS.txt ==="
(
  cd "${OUT_DIR}"
  sha256sum \
    Image.lz4 \
    dtb.img \
    dtbo.img \
    kernelsu.ko \
    ksuinit-aarch64 \
    signed-modules.tar.zst \
    signing_key.x509 \
    muzel.config \
    KSU_SYMBOL_AUDIT.txt \
    BUILD_INFO.txt > SHA256SUMS.txt
)

cat "${OUT_DIR}/BUILD_INFO.txt"
echo "=== SHA256SUMS.txt ==="
cat "${OUT_DIR}/SHA256SUMS.txt"
