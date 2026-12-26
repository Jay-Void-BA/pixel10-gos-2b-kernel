#!/usr/bin/env bash
# Non-interactive integration of tiann/KernelSU into GrapheneOS/kernel_pixel (6.18 Kleaf)
# Strictly avoids out-of-tree symlinks (Bazel glob sandbox compatibility) and
# injects a static KSU_VERSION (Bazel sandbox strips .git/**).

set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <kernel_pixel_dir> <kernelsu_dir> <ksu_version>" >&2
  exit 1
fi

KERNEL_PIXEL_DIR="$(realpath "$1")"
KSU_DIR="$(realpath "$2")"
KSU_VERSION="$3"

if [[ ! "${KSU_VERSION}" =~ ^[0-9]+$ ]] || (( KSU_VERSION < 30000 )); then
  echo "ERROR: Invalid static KSU_VERSION='${KSU_VERSION}' (must be integer >= 30000)" >&2
  exit 1
fi

COMMON_DIR="${KERNEL_PIXEL_DIR}/common"
TARGET_KSU_DIR="${COMMON_DIR}/drivers/kernelsu"

[[ -d "${COMMON_DIR}/drivers" ]] || { echo "ERROR: Missing ${COMMON_DIR}/drivers" >&2; exit 1; }
[[ -d "${KSU_DIR}/kernel" ]] || { echo "ERROR: Missing ${KSU_DIR}/kernel" >&2; exit 1; }

echo "=== 1. Physical copy of KernelSU/kernel -> common/drivers/kernelsu (no symlinks) ==="
rm -rf "${TARGET_KSU_DIR}"
mkdir -p "${TARGET_KSU_DIR}"
cp -aL "${KSU_DIR}/kernel/." "${TARGET_KSU_DIR}/"

# Remove standalone external-module / dev clutter so Bazel sees clean in-tree Kbuild sources only.
rm -rf \
  "${TARGET_KSU_DIR}/Makefile" \
  "${TARGET_KSU_DIR}/setup.sh" \
  "${TARGET_KSU_DIR}/build-all.sh" \
  "${TARGET_KSU_DIR}/build-all-x64.sh" \
  "${TARGET_KSU_DIR}/tools" \
  "${TARGET_KSU_DIR}/.vscode" \
  "${TARGET_KSU_DIR}/.clang-format" \
  "${TARGET_KSU_DIR}/.clangd.example" \
  "${TARGET_KSU_DIR}/.gitignore" \
  "${TARGET_KSU_DIR}/.git"

# Hard-assert zero symlinks inside common/drivers/kernelsu (avoid find|grep -q SIGPIPE)
if [[ -n "$(find "${TARGET_KSU_DIR}" -type l -print -quit)" ]]; then
  echo "ERROR: Symlink detected inside ${TARGET_KSU_DIR}; Bazel glob rejects cross-package symlinks!" >&2
  find "${TARGET_KSU_DIR}" -type l >&2
  exit 1
fi

echo "=== 2. Verify ANDROID_GKI_VFS_internal namespace import exists ==="
grep -q 'ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver' "${TARGET_KSU_DIR}/core/init.c"

echo "=== 2b. Preserve ARM64 MTE tags on uaccess pointers (fix -EFAULT under MTE_FORCE_ON) ==="
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "${SCRIPT_DIR}/patch_ksu_mte.py" "${TARGET_KSU_DIR}"

echo "=== 3. Patch common/drivers/kernelsu/Kconfig (default n so base GKI stays untouched) ==="
python3 - "${TARGET_KSU_DIR}/Kconfig" <<'PY'
import sys
path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
old = 'config KSU\n\ttristate "KernelSU function support"\n\tdepends on KPROBES && EXT4_FS\n\tdefault y'
new = 'config KSU\n\ttristate "KernelSU function support"\n\tdepends on KPROBES && EXT4_FS\n\tdefault n'
if old not in txt:
    raise SystemExit("ERROR: Expected config KSU default y block not found in Kconfig")
open(path, "w", encoding="utf-8").write(txt.replace(old, new, 1))
PY

echo "=== 4. Patch common/drivers/kernelsu/Kbuild (static KSU_VERSION=${KSU_VERSION} & warning flags) ==="
python3 - "${TARGET_KSU_DIR}/Kbuild" "${KSU_VERSION}" <<'PY'
import re, sys

path, ksu_version = sys.argv[1], sys.argv[2]
txt = open(path, "r", encoding="utf-8").read()

# Verify relative $(src) handling already exists in upstream Kbuild
if 'KSU_KERNEL_DIR := $(srctree)/$(src)' not in txt:
    raise SystemExit("ERROR: Expected srctree/src handling missing in Kbuild")

# Replace dynamic git version detection block with static version injection
pattern = re.compile(
    r"MDIR := \$\(dir \$\(abspath \$\(lastword \$\(MAKEFILE_LIST\)\)\)\).*?"
    r"ccflags-y \+= -DKSU_VERSION=16\nendif",
    re.S,
)
replacement = f"""# Statically injected for hermetic Bazel/Kleaf sandbox (which strips .git/**)
KSU_VERSION := {ksu_version}
$(info -- KernelSU static version: $(KSU_VERSION))
ccflags-y += -DKSU_VERSION=$(KSU_VERSION)"""

new_txt, count = pattern.subn(replacement, txt, count=1)
if count != 1:
    raise SystemExit(f"ERROR: Failed to replace KSU_VERSION git block (matches={count})")

# Suppress -Wmissing-declarations injected by Pixel device_build.bzl kcflags
if "-Wno-missing-declarations" not in new_txt:
    new_txt = new_txt.replace(
        "-Wno-missing-prototypes",
        "-Wno-missing-prototypes -Wno-missing-declarations",
        1,
    )

open(path, "w", encoding="utf-8").write(new_txt)
PY

grep -q "ccflags-y += -DKSU_VERSION=\$(KSU_VERSION)" "${TARGET_KSU_DIR}/Kbuild"
grep -q "KSU_VERSION := ${KSU_VERSION}" "${TARGET_KSU_DIR}/Kbuild"

echo "=== 5. Hook common/drivers/Kconfig and common/drivers/Makefile ==="
python3 - "${COMMON_DIR}/drivers/Kconfig" "${COMMON_DIR}/drivers/Makefile" <<'PY'
import sys

kconfig_path, makefile_path = sys.argv[1], sys.argv[2]

kcfg = open(kconfig_path, "r", encoding="utf-8").read()
if 'source "drivers/kernelsu/Kconfig"' not in kcfg:
    idx = kcfg.rfind("endmenu")
    if idx == -1:
        raise SystemExit("ERROR: endmenu not found in common/drivers/Kconfig")
    kcfg = kcfg[:idx] + 'source "drivers/kernelsu/Kconfig"\n\n' + kcfg[idx:]
    open(kconfig_path, "w", encoding="utf-8").write(kcfg)

mk = open(makefile_path, "r", encoding="utf-8").read()
if "obj-$(CONFIG_KSU)" not in mk:
    if not mk.endswith("\n"):
        mk += "\n"
    mk += "obj-$(CONFIG_KSU)\t\t+= kernelsu/\n"
    open(makefile_path, "w", encoding="utf-8").write(mk)
PY

echo "=== 5b. Ensure security/selinux/{flask.h,av_permissions.h} are generated before modules when CONFIG_KSU is set ==="
python3 - "${COMMON_DIR}/Makefile" <<'PY'
import re, sys

path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
marker = "ksu_selinux_headers:"
if marker not in txt:
    # Match the single non-nested `ifdef CONFIG_HEADERS_INSTALL ... endif` block
    # containing `prepare: headers` (supports both Linux 6.18.67 and Linux 6.18.70+
    # where `scripts: scripts_unifdef` sits inside the same block).
    block_re = re.compile(
        r"(?m)^ifdef CONFIG_HEADERS_INSTALL[ \t]*\n"
        r"(?:(?!^[ \t]*(?:ifdef|ifndef|ifeq|ifneq|endif)\b)[^\n]*\n)*?"
        r"^prepare: headers[ \t]*\n"
        r"(?:(?!^[ \t]*(?:ifdef|ifndef|ifeq|ifneq|endif)\b)[^\n]*\n)*?"
        r"^endif[ \t]*$"
    )
    matches = list(block_re.finditer(txt))
    if len(matches) != 1:
        raise SystemExit(
            f"ERROR: Expected 1 CONFIG_HEADERS_INSTALL/prepare: headers block in common/Makefile, found {len(matches)}"
        )
    m = matches[0]
    addition = (
        m.group(0)
        + "\n\n"
        + "ifdef CONFIG_KSU\n"
        + "PHONY += ksu_selinux_headers\n"
        + "ksu_selinux_headers: prepare0\n"
        + "\t@mkdir -p security/selinux\n"
        + "\t$(Q)$(MAKE) $(build)=security/selinux security/selinux/flask.h\n"
        + "prepare: ksu_selinux_headers\n"
        + "endif"
    )
    txt = txt[: m.start()] + addition + txt[m.end() :]
    open(path, "w", encoding="utf-8").write(txt)
PY

echo "=== 6. Enable CONFIG_KSU=m (and disable KSU_DEBUG) in muzel_defconfig ==="
MUZEL_DEFCONFIG="${KERNEL_PIXEL_DIR}/private/devices/google/muzel/muzel_defconfig"
if ! grep -q '^CONFIG_KSU=m$' "${MUZEL_DEFCONFIG}"; then
  cat >> "${MUZEL_DEFCONFIG}" <<'EOF'

# KernelSU in-tree LKM (Plan 2B; KSU_DEBUG explicitly disabled)
CONFIG_KSU=m
# CONFIG_KSU_DEBUG is not set
EOF
fi

echo "=== 7. Register drivers/kernelsu/kernelsu.ko in LGA_MODULE_OUTS ==="
LGA_CONSTANTS="${KERNEL_PIXEL_DIR}/private/devices/google/lga/constants.bzl"
python3 - "${LGA_CONSTANTS}" <<'PY'
import sys

path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
entry = '    "drivers/kernelsu/kernelsu.ko",'
if entry not in txt:
    anchor = '    "drivers/i2c/i2c-dev.ko",'
    if anchor not in txt:
        raise SystemExit("ERROR: Expected anchor in LGA_MODULE_OUTS not found")
    txt = txt.replace(anchor, anchor + "\n" + entry, 1)
    open(path, "w", encoding="utf-8").write(txt)
PY

echo "=== 8. Exempt standalone kernelsu.ko from verify_intree_modules.bzl ==="
# kernelsu.ko is intentionally kept out of vendor_kernel_boot / vendor_dlkm so it
# can be injected into init_boot.img offline via ksud boot-patch.
VERIFY_INTREE="${KERNEL_PIXEL_DIR}/private/devices/google/common/kleaf/verify_intree_modules.bzl"
python3 - "${VERIFY_INTREE}" <<'PY'
import sys

path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
old = 'sets.make([f for f in ctx.files.kernel_build if f.extension == "ko"]),'
new = 'sets.make([f for f in ctx.files.kernel_build if f.extension == "ko" and f.basename != "kernelsu.ko"]),'
if new not in txt:
    if old not in txt:
        raise SystemExit("ERROR: Expected line not found in verify_intree_modules.bzl")
    txt = txt.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(txt)
PY

echo "=== 9. Export internal kernel symbols needed by CONFIG_KSU=m under CONFIG_MODULE_SIG_FORCE=y ==="
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${KSU_ADDED_EXPORTS_FILE:-}" ]]; then
  python3 "${SCRIPT_DIR}/export_ksu_symbols.py" "${COMMON_DIR}" "${KSU_ADDED_EXPORTS_FILE}"
else
  python3 "${SCRIPT_DIR}/export_ksu_symbols.py" "${COMMON_DIR}"
fi

echo "=== Integration complete ==="
