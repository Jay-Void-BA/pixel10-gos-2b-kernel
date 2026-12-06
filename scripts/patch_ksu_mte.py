#!/usr/bin/env python3
"""Preserve ARM64 MTE user-pointer tags in KernelSU uaccess paths.

On Pixel 10 (Tensor G5 / ARM64) running GrapheneOS with synchronous MTE
(bootloader.pixel.MTE_FORCE_ON + hardened_malloc heap tagging), userspace
string/array pointers carry non-zero hardware MTE tags in bits [59:56].

Linux 6.18's arm64 strncpy_from_user() / copy_from_user() already strip tags
internally for access_ok() range checks while preserving the tag for LDTR
hardware tag verification. Calling untagged_addr() beforehand zeroes bits
[59:56], causing synchronous MTE tag check faults (-EFAULT) whenever KernelSU
inspects MTE-tagged execve filenames/argv/envp (notably preventing
ksu_execve_hook_ksud_common() from detecting /system/bin/app_process64
-Xzygote and triggering on_post_fs_data / track_throne).
"""

from __future__ import annotations

import os
import sys


PATCHES = [
    (
        "runtime/ksud_integration.c",
        "    addr = untagged_addr((unsigned long)filename_user);\n"
        "    fn = (const char __user *)addr;",
        "    addr = (unsigned long)filename_user;\n"
        "    fn = (const char __user *)addr;",
    ),
    (
        "feature/sucompat.c",
        "    addr = untagged_addr((unsigned long)*filename_user);\n"
        "    fn = (const char __user *)addr;",
        "    addr = (unsigned long)*filename_user;\n"
        "    fn = (const char __user *)addr;",
    ),
    (
        "hook/syscall_event_bridge.c",
        "    addr = untagged_addr((unsigned long)*filename_user);\n"
        "    fn = (const char __user *)addr;",
        "    addr = (unsigned long)*filename_user;\n"
        "    fn = (const char __user *)addr;",
    ),
    (
        "preinit/preinit.c",
        "    if (strncpy_from_user(path, (const char __user *)untagged_addr((unsigned long)*filename_user), sizeof(path) - 1) <",
        "    if (strncpy_from_user(path, *filename_user, sizeof(path) - 1) <",
    ),
    (
        "feature/adb_root.c",
        "    fn = (char __user *)untagged_addr((unsigned long)filename_user);",
        "    fn = (char __user *)filename_user;",
    ),
    (
        "feature/adb_root.c",
        "    envp = (char __user **)untagged_addr((unsigned long)*envp_p);",
        "    envp = (unsigned long)*envp_p;",
    ),
    (
        "sulog/event.c",
        "    ret = strncpy_from_user_nofault(dst, (const void __user *)untagged_addr((unsigned long)filename_user), dst_len);",
        "    ret = strncpy_from_user_nofault(dst, filename_user, dst_len);",
    ),
    (
        "sulog/event.c",
        "            strncpy_from_user_nofault(arg, (const void __user *)untagged_addr((unsigned long)arg_user), sizeof(arg));",
        "            strncpy_from_user_nofault(arg, arg_user, sizeof(arg));",
    ),
]

FORBIDDEN_MTE_TAG_STRIPS = (
    "untagged_addr(",
    "untagged_addr_remote(",
)


def find_forbidden_untagged_calls(ksu_dir: str) -> list[str]:
    """Scan all C/H sources under ksu_dir for any remaining MTE tag-stripping calls."""
    leftovers: list[str] = []
    for root, _, files in os.walk(ksu_dir):
        for fn in sorted(files):
            if not fn.endswith((".c", ".h")):
                continue
            p = os.path.join(root, fn)
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    if any(tok in line for tok in FORBIDDEN_MTE_TAG_STRIPS):
                        leftovers.append(f"{os.path.relpath(p, ksu_dir)}:{lineno}: {line.strip()}")
    return leftovers


def patch_ksu_tree(ksu_dir: str) -> int:
    ksu_dir = os.path.realpath(ksu_dir)
    if not os.path.isdir(ksu_dir):
        print(f"ERROR: Directory not found: {ksu_dir}", file=sys.stderr)
        return 1

    applied = 0
    for rel_path, old, new in PATCHES:
        full_path = os.path.join(ksu_dir, rel_path)
        if not os.path.isfile(full_path):
            print(f"ERROR: Missing expected file: {full_path}", file=sys.stderr)
            return 1
        with open(full_path, "r", encoding="utf-8") as fh:
            txt = fh.read()
        if new in txt and old not in txt:
            print(f"  [SKIP] Already patched: {rel_path}")
            continue
        count = txt.count(old)
        if count != 1:
            print(
                f"ERROR: Expected 1 occurrence of patch target in {rel_path}, found {count}",
                file=sys.stderr,
            )
            return 1
        txt = txt.replace(old, new, 1)
        with open(full_path, "w", encoding="utf-8") as fh:
            fh.write(txt)
        applied += 1
        print(f"  [OK] Preserved MTE tag in {rel_path}")

    # Hard-assert zero remaining untagged_addr() or untagged_addr_remote() calls
    leftovers = find_forbidden_untagged_calls(ksu_dir)
    if leftovers:
        print(
            "ERROR: Unexpected remaining untagged_addr()/untagged_addr_remote() calls:",
            file=sys.stderr,
        )
        for item in leftovers:
            print(f"  {item}", file=sys.stderr)
        return 1

    print(
        f"=== KernelSU ARM64 MTE patch complete "
        f"(applied={applied}, remaining untagged_addr/untagged_addr_remote=0) ==="
    )
    return 0


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <drivers/kernelsu_dir>", file=sys.stderr)
        return 1
    return patch_ksu_tree(sys.argv[1])


if __name__ == "__main__":
    raise SystemExit(main())
