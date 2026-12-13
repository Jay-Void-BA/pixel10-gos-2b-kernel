#!/usr/bin/env python3
"""Verify Phase 2 kernel, official Image.lz4, dtbo.img, and dtb.img parity.

Guarantees:
1. Official OTA boot/kernel.img Linux 6.18 release string matches CI Image.lz4
   (after stripping `-dirty`).
2. When CI BUILD_INFO.txt records `official_image_lz4_sha256` (from GrapheneOS
   device_google_laguna-kernels_6.18@prebuilt_kernel_rev), official OTA
   boot/kernel.img MUST match it bit-for-bit. This catches vendor-module-only
   kernel updates (such as 2026113000 vs 2026120400) where kernel_release,
   dtbo.img, and dtb.img are all identical.
3. Under `--allow-userland-only-reuse` with a newer OTA (`ota_ver != ci_stable`),
   `official_image_lz4_sha256` is REQUIRED (Fail-Closed on legacy BUILD_INFO.txt).
4. Official OTA `dtbo.img` AND `vendor_kernel_boot/dtb.img` MUST match CI
   `dtbo.img` and `dtb.img` bit-for-bit (catching DTB-only updates such as
   2026120600 vs 2026121000 where dtbo.img stayed unchanged).
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RELEASE_RE = re.compile(rb"Linux version (6\.18[^\s\x00]+)")


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decompress_lz4(path: str | Path) -> bytes:
    try:
        return subprocess.check_output(["lz4", "-d", "-c", str(path)], stderr=subprocess.PIPE)
    except FileNotFoundError as exc:
        raise RuntimeError("Required tool 'lz4' not found in PATH") from exc
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(f"Failed to decompress LZ4 image {path}: {err}") from exc


def parse_build_info(ci_dir: str | Path) -> dict[str, str]:
    bi_path = Path(ci_dir) / "BUILD_INFO.txt"
    if not bi_path.is_file():
        raise RuntimeError(f"Missing {bi_path}")
    bi: dict[str, str] = {}
    for line in bi_path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            bi[k.strip()] = v.strip()
    return bi


def verify_parity(
    *,
    orig_kernel: str | Path,
    orig_dtbo: str | Path,
    orig_dtb: str | Path,
    ci_dir: str | Path,
    ota_ver: str,
    allow_userland_reuse: bool,
    decompress_fn: Callable[[str | Path], bytes] = decompress_lz4,
) -> dict:
    ci_path = Path(ci_dir)
    for label, req_path in (
        ("official boot/kernel.img", Path(orig_kernel)),
        ("CI Image.lz4", ci_path / "Image.lz4"),
        ("official dtbo.img", Path(orig_dtbo)),
        ("CI dtbo.img", ci_path / "dtbo.img"),
        ("official vendor_kernel_boot/dtb.img", Path(orig_dtb)),
        ("CI dtb.img", ci_path / "dtb.img"),
    ):
        if not req_path.is_file():
            raise RuntimeError(f"Missing required file ({label}): {req_path}")

    bi = parse_build_info(ci_path)

    # 1. Compare stock kernel release vs CI kernel_release (stripping -dirty)
    orig_raw = decompress_fn(orig_kernel)
    ci_raw = decompress_fn(ci_path / "Image.lz4")
    m_orig = RELEASE_RE.search(orig_raw)
    m_ci = RELEASE_RE.search(ci_raw)
    if not m_orig or not m_ci:
        raise RuntimeError("Could not extract Linux 6.18 release string from official or CI Image.lz4")
    orig_rel = m_orig.group(1).decode("utf-8", "replace")
    ci_rel = m_ci.group(1).decode("utf-8", "replace")
    if ci_rel.replace("-dirty", "") != orig_rel:
        raise RuntimeError(f"Kernel release mismatch! official={orig_rel} vs ci={ci_rel}")

    # 2. Enforce cross-version opt-in and verify official OTA boot/kernel.img against
    #    CI BUILD_INFO official_image_lz4_sha256 (fail-closed whenever exact version is unproven)
    ci_stable = bi.get("frankel_stable", "").strip()
    exact_version_proven = bool(ci_stable and ci_stable != "unknown" and ota_ver == ci_stable)
    if ci_stable and ci_stable != "unknown" and ota_ver != ci_stable and not allow_userland_reuse:
        raise RuntimeError(
            f"Version mismatch! Official OTA={ota_ver}, CI BUILD_INFO frankel_stable={ci_stable}. "
            "Refusing cross-version mix without --allow-userland-only-reuse."
        )

    h_orig_img = sha256_file(orig_kernel)
    want_official_img = bi.get("official_image_lz4_sha256", "").strip().lower()
    official_image_verified = False

    if SHA256_RE.match(want_official_img):
        if h_orig_img != want_official_img:
            raise RuntimeError(
                f"Official OTA boot/kernel.img ({h_orig_img[:16]}...) != CI BUILD_INFO "
                f"official_image_lz4_sha256 ({want_official_img[:16]}...)! "
                "Refusing to mix different upstream prebuilt kernels (catches vendor-module-only "
                "kernel updates even when kernel_release and dtbo/dtb are identical)."
            )
        official_image_verified = True
    elif want_official_img and want_official_img != "unknown":
        raise RuntimeError(
            f"Malformed official_image_lz4_sha256 in BUILD_INFO.txt: {want_official_img!r}"
        )
    elif not exact_version_proven:
        raise RuntimeError(
            "official_image_lz4_sha256 in CI BUILD_INFO.txt is required whenever exact "
            "frankel_stable == ota_ver parity is not proven (cross-version reuse or legacy "
            "BUILD_INFO.txt lacking frankel_stable)! Rebuild CI artifacts first."
        )

    # 3. Compare official raw dtbo.img vs CI dtbo.img
    h_orig_dtbo = sha256_file(orig_dtbo)
    h_ci_dtbo = sha256_file(ci_path / "dtbo.img")
    if h_orig_dtbo != h_ci_dtbo:
        raise RuntimeError(
            f"Official dtbo.img ({h_orig_dtbo[:16]}...) != CI dtbo.img ({h_ci_dtbo[:16]}...)! "
            "This indicates device-tree overlay mismatch between OTA and CI artifacts."
        )

    # 4. Compare official vendor_kernel_boot dtb.img vs CI dtb.img
    h_orig_dtb = sha256_file(orig_dtb)
    h_ci_dtb = sha256_file(ci_path / "dtb.img")
    if h_orig_dtb != h_ci_dtb:
        raise RuntimeError(
            f"Official vendor_kernel_boot dtb.img ({h_orig_dtb[:16]}...) != CI dtb.img "
            f"({h_ci_dtb[:16]}...)! This indicates device-tree blob mismatch between OTA and CI artifacts."
        )

    return {
        "orig_rel": orig_rel,
        "ci_rel": ci_rel,
        "official_image_verified": official_image_verified,
        "orig_image_sha256": h_orig_img,
        "dtbo_sha256": h_orig_dtbo,
        "dtb_sha256": h_orig_dtb,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 7:
        print(
            "Usage: verify_phase2_parity.py <orig_kernel> <orig_dtbo> <orig_dtb> "
            "<ci_dir> <ota_ver> <allow_userland_reuse:0|1>",
            file=sys.stderr,
        )
        return 2

    orig_k, orig_dtbo, orig_dtb, ci_dir, ota_ver, allow_flag = argv[1:7]
    if allow_flag not in ("0", "1"):
        print(f"ERROR: Invalid allow_userland_reuse flag: {allow_flag!r} (expected 0 or 1)", file=sys.stderr)
        return 2
    try:
        res = verify_parity(
            orig_kernel=orig_k,
            orig_dtbo=orig_dtbo,
            orig_dtb=orig_dtb,
            ci_dir=ci_dir,
            ota_ver=ota_ver,
            allow_userland_reuse=(allow_flag == "1"),
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"  [OK] Kernel release base match: official={res['orig_rel']} <-> ci={res['ci_rel']}")
    if res["official_image_verified"]:
        print(
            f"  [OK] Official OTA boot/kernel.img matches CI official_image_lz4_sha256 "
            f"({res['orig_image_sha256'][:16]}...)"
        )
    else:
        print(
            "  [WARN] Legacy CI BUILD_INFO.txt has no official_image_lz4_sha256; "
            "exact-version parity relies on kernel_release + dtbo.img + dtb.img",
            file=sys.stderr,
        )
    print(f"  [OK] dtbo.img bit-for-bit match with official OTA ({res['dtbo_sha256'][:16]}...)")
    print(f"  [OK] dtb.img bit-for-bit match with official OTA ({res['dtb_sha256'][:16]}...)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
