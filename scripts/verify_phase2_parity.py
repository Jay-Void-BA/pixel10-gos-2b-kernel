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
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Callable

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RELEASE_RE = re.compile(rb"Linux version (6\.\d+[^\s\x00]+)")
RELEASE_GIT_COMMIT_RE = re.compile(r"-g[0-9a-f]{7,40}(?=-|$)")

# All 23 Google hardware-signed ARB firmware partitions on Pixel 10 (frankel / muzel)
ARB_FIRMWARE_23_PARTITIONS = frozenset(
    {
        "abl",
        "bl31",
        "cap",
        "cpm",
        "dbc",
        "dbl",
        "dram_init_0",
        "dram_init_1",
        "dram_init_2",
        "dram_init_3",
        "dram_init_4",
        "dram_init_5",
        "dram_init_6",
        "dram_init_7",
        "dram_init_8",
        "dram_init_9",
        "dram_phy",
        "gc",
        "gdmc",
        "gsa_bl1",
        "gsa_fw",
        "modem",
        "tzsw",
    }
)

# Allowed modified partitions in signed OTAs (all 23 Google hardware-ARB firmware
# partitions + 4 untouched AVB partitions MUST remain 100% bit-for-bit identical)
ALLOWED_RESCUE_DIFF_PARTITIONS = frozenset({"system", "vendor_boot", "vbmeta"})
ALLOWED_ROOT_DIFF_PARTITIONS = frozenset(
    {
        "boot",
        "dtbo",
        "init_boot",
        "vendor_kernel_boot",
        "system_dlkm",
        "vendor_dlkm",
        "system",
        "vendor_boot",
        "vbmeta",
    }
)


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

    # 1. Extract stock & CI kernel releases and verify BUILD_INFO consistency
    orig_raw = decompress_fn(orig_kernel)
    ci_raw = decompress_fn(ci_path / "Image.lz4")
    m_orig = RELEASE_RE.search(orig_raw)
    m_ci = RELEASE_RE.search(ci_raw)
    if not m_orig or not m_ci:
        raise RuntimeError("Could not extract Linux 6.x release string from official or CI Image.lz4")
    orig_rel = m_orig.group(1).decode("utf-8", "replace")
    ci_rel = m_ci.group(1).decode("utf-8", "replace")
    bi_rel = bi.get("kernel_release", "").strip()
    if bi_rel and bi_rel != "unknown" and bi_rel != ci_rel:
        raise RuntimeError(
            f"CI BUILD_INFO.txt kernel_release ({bi_rel}) != CI Image.lz4 release ({ci_rel})!"
        )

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

    # 5. Enforce kernel release match: exact match by default; allow an upstream
    #    kernel_common git-hash rebase (e.g. GrapheneOS 2026121600 gbe612a641401 vs
    #    gdd9e9d4ad39b) ONLY when normalized 6.x.y-android*-<N>-g<SHA>-<suffix> is
    #    identical (exactly one -g<hex> token, -dirty permitted ONLY immediately after
    #    -g<hex>) AND official_image_lz4_sha256 + dtbo + dtb all verified bit-for-bit.
    ci_rel_clean = re.sub(r"(-g[0-9a-f]{7,40})-dirty(?=-|$)", r"\1", ci_rel, count=1)
    ci_dirty = ci_rel_clean != ci_rel
    common_commit_rebased = False
    if ci_rel_clean != orig_rel:
        orig_g = RELEASE_GIT_COMMIT_RE.findall(orig_rel)
        ci_g = RELEASE_GIT_COMMIT_RE.findall(ci_rel_clean)
        norm_orig = RELEASE_GIT_COMMIT_RE.sub("-g<SHA>", orig_rel, count=1)
        norm_ci = RELEASE_GIT_COMMIT_RE.sub("-g<SHA>", ci_rel_clean, count=1)
        if (
            official_image_verified
            and len(orig_g) == 1
            and len(ci_g) == 1
            and norm_orig == norm_ci
        ):
            common_commit_rebased = True
        else:
            raise RuntimeError(f"Kernel release mismatch! official={orig_rel} vs ci={ci_rel}")

    return {
        "orig_rel": orig_rel,
        "ci_rel": ci_rel,
        "ci_dirty": ci_dirty,
        "official_image_verified": official_image_verified,
        "common_commit_rebased": common_commit_rebased,
        "orig_image_sha256": h_orig_img,
        "dtbo_sha256": h_orig_dtbo,
        "dtb_sha256": h_orig_dtb,
    }


def parse_avb_info_text(info: str, label: str = "image") -> dict:
    """Strictly parse `avbroot avb info` output; fail closed on any missing field."""
    m_alg = re.search(r"algorithm_type:\s*([A-Za-z0-9_]+),", info)
    m_ri = re.search(r"rollback_index:\s*(\d+),", info)
    m_fl = re.search(r"rollback_index:\s*\d+,\s*\n\s*flags:\s*(\d+),", info)
    m_ril = re.search(r"rollback_index_location:\s*(\d+),", info)
    m_pk = re.search(r'public_key:\s*"([0-9a-f]*)"', info)
    parts = set(re.findall(r'partition_name:\s*"([^"]+)"', info))
    all_flags = [int(x) for x in re.findall(r"flags:\s*(\d+),", info)]

    missing = []
    if not m_alg:
        missing.append("algorithm_type")
    if not m_ri:
        missing.append("rollback_index")
    if not m_fl:
        missing.append("header flags")
    if not m_ril:
        missing.append("rollback_index_location")
    if not all_flags:
        missing.append("any flags")
    if missing:
        raise RuntimeError(
            f"Fail-Closed: could not parse AVB metadata ({', '.join(missing)}) from {label}!"
        )

    return {
        "alg": m_alg.group(1),
        "ri": int(m_ri.group(1)),
        "flags": int(m_fl.group(1)),
        "ril": int(m_ril.group(1)),
        "pk": m_pk.group(1) if m_pk else "",
        "parts": parts,
        "all_flags": all_flags,
    }


def assert_avb_zero_flags(meta: dict, label: str) -> None:
    """Assert header flags, all descriptor flags, and rollback_index_location == 0."""
    if meta["flags"] != 0 or any(f != 0 for f in meta["all_flags"]):
        raise RuntimeError(
            f"ERROR: {label} has non-zero AVB flags (header={meta['flags']}, all={meta['all_flags']}) — "
            "dm-verity / AVB enforcement would be weakened!"
        )
    if meta["ril"] != 0:
        raise RuntimeError(
            f"ERROR: {label} has unexpected rollback_index_location={meta['ril']} (expected 0)!"
        )


def _pb_varint(buf: bytes, idx: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if idx >= len(buf):
            raise RuntimeError("Truncated varint in OTA payload manifest")
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, idx
        shift += 7


def _pb_fields(buf: bytes):
    idx = 0
    n = len(buf)
    while idx < n:
        key, idx = _pb_varint(buf, idx)
        field_no, wire_type = key >> 3, key & 7
        if wire_type == 0:
            v, idx = _pb_varint(buf, idx)
            yield field_no, wire_type, v
        elif wire_type == 2:
            length, idx = _pb_varint(buf, idx)
            if idx + length > n:
                raise RuntimeError("Truncated length-delimited field in OTA payload manifest")
            yield field_no, wire_type, buf[idx : idx + length]
            idx += length
        elif wire_type == 5:
            yield field_no, wire_type, buf[idx : idx + 4]
            idx += 4
        elif wire_type == 1:
            yield field_no, wire_type, buf[idx : idx + 8]
            idx += 8
        else:
            raise RuntimeError(f"Unsupported protobuf wire type {wire_type} in OTA payload manifest")


def parse_ota_payload_manifest(ota_zip_path: str | Path) -> dict:
    """Parse Android OTA payload.bin DeltaArchiveManifest directly from zip (zero extraction)."""
    path = Path(ota_zip_path)
    with zipfile.ZipFile(path) as zf:
        zi = zf.getinfo("payload.bin")
        with open(path, "rb") as fh:
            fh.seek(zi.header_offset)
            lhdr = fh.read(30)
            if lhdr[:4] != b"PK\x03\x04":
                raise RuntimeError(f"Invalid zip local header for payload.bin in {path}")
            name_len, extra_len = struct.unpack("<HH", lhdr[26:30])
            fh.seek(zi.header_offset + 30 + name_len + extra_len)
            magic = fh.read(4)
            if magic != b"CrAU":
                raise RuntimeError(f"Invalid payload.bin magic in {path}: {magic!r}")
            version, manifest_size = struct.unpack(">QQ", fh.read(16))
            if version >= 2:
                fh.read(4)  # metadata_signature_size
            manifest_bytes = fh.read(manifest_size)

    max_timestamp = None
    security_patch_level = None
    partitions: dict[str, tuple[int, str, int]] = {}
    old_info_partitions: set[str] = set()
    op_counts: dict[str, int] = {}
    groups: dict[str, tuple[int, list[str]]] = {}
    block_devices: dict[str, int] = {}

    for fno, wt, val in _pb_fields(manifest_bytes):
        if fno == 14 and wt == 0:
            max_timestamp = int(val)
        elif fno == 18 and wt == 2:
            security_patch_level = val.decode("utf-8", "replace")
        elif fno == 13 and wt == 2:
            pname = None
            psize = None
            phash = None
            est_cow = 0
            has_old_info = False
            ops = 0
            for pf, pwt, pval in _pb_fields(val):
                if pf == 1 and pwt == 2:
                    pname = pval.decode("utf-8", "replace")
                elif pf == 6 and pwt == 2:
                    has_old_info = True
                elif pf == 7 and pwt == 2:
                    for nf, nwt, nval in _pb_fields(pval):
                        if nf == 1 and nwt == 0:
                            psize = int(nval)
                        elif nf == 2 and nwt == 2:
                            phash = nval.hex()
                elif pf == 8 and pwt == 2:
                    ops += 1
                elif pf == 19 and pwt == 0:
                    est_cow = int(pval)
            if pname is None or psize is None or phash is None:
                raise RuntimeError(f"Incomplete PartitionUpdate entry in {path}: {pname!r}")
            partitions[pname] = (psize, phash, est_cow)
            if has_old_info:
                old_info_partitions.add(pname)
            op_counts[pname] = ops
        elif fno == 15 and wt == 2:
            for gf, gwt, gval in _pb_fields(val):
                if gf == 1 and gwt == 2:
                    gname = None
                    gsize = 0
                    gparts: list[str] = []
                    for sf, swt, sval in _pb_fields(gval):
                        if sf == 1 and swt == 2:
                            gname = sval.decode("utf-8", "replace")
                        elif sf == 2 and swt == 0:
                            gsize = int(sval)
                        elif sf == 3 and swt == 2:
                            gparts.append(sval.decode("utf-8", "replace"))
                    if gname:
                        groups[gname] = (gsize, gparts)
                elif gf == 9 and gwt == 2:
                    bname = None
                    bsize = None
                    for sf, swt, sval in _pb_fields(gval):
                        if sf == 1 and swt == 2:
                            bname = sval.decode("utf-8", "replace")
                        elif sf == 2 and swt == 0:
                            bsize = int(sval)
                    if not bname or bsize is None:
                        raise RuntimeError(
                            f"Incomplete SuperBlockDevice entry in {path}: name={bname!r}, size={bsize!r}"
                        )
                    if bname in block_devices:
                        raise RuntimeError(
                            f"Duplicate SuperBlockDevice entry in {path}: {bname!r}"
                        )
                    block_devices[bname] = bsize

    if not partitions:
        raise RuntimeError(f"No partitions parsed from payload.bin in {path}")
    return {
        "max_timestamp": max_timestamp,
        "security_patch_level": security_patch_level,
        "partitions": partitions,
        "old_info_partitions": old_info_partitions,
        "op_counts": op_counts,
        "groups": groups,
        "block_devices": block_devices,
    }


def audit_payload_manifest_pair(
    orig_m: dict,
    signed_m: dict,
    *,
    label: str,
    is_root: bool,
) -> dict:
    """Assert all untouched partitions (incl. all 23 Google ARB firmware partitions),
    timestamps, SPL, and super dynamic group + COW headroom."""
    if signed_m.get("max_timestamp") != orig_m.get("max_timestamp"):
        raise RuntimeError(
            f"ERROR: {label} payload max_timestamp drifted: "
            f"{signed_m.get('max_timestamp')} != official {orig_m.get('max_timestamp')}"
        )
    if signed_m.get("security_patch_level") != orig_m.get("security_patch_level"):
        raise RuntimeError(
            f"ERROR: {label} payload security_patch_level drifted: "
            f"{signed_m.get('security_patch_level')} != official {orig_m.get('security_patch_level')}"
        )

    orig_parts = orig_m["partitions"]
    signed_parts = signed_m["partitions"]
    if set(orig_parts.keys()) != set(signed_parts.keys()):
        raise RuntimeError(
            f"ERROR: {label} partition set mismatch! "
            f"missing={sorted(set(orig_parts) - set(signed_parts))}, "
            f"extra={sorted(set(signed_parts) - set(orig_parts))}"
        )

    allowed_diff = ALLOWED_ROOT_DIFF_PARTITIONS if is_root else ALLOWED_RESCUE_DIFF_PARTITIONS
    unchanged = 0
    changed: list[str] = []
    unexpected: list[str] = []
    for pname in sorted(orig_parts.keys()):
        osize, ohash, _ = orig_parts[pname]
        ssize, shash, _ = signed_parts[pname]
        if (osize, ohash) == (ssize, shash):
            unchanged += 1
        else:
            changed.append(pname)
            if pname not in allowed_diff:
                unexpected.append(pname)

    if unexpected:
        raise RuntimeError(
            f"ERROR: {label} unexpectedly modified protected partition(s) "
            f"(hardware-ARB firmware or non-target AVB): {unexpected}!"
        )

    # Explicitly assert all 23 Google hardware-ARB firmware partitions are present & untouched
    missing_arb = sorted(ARB_FIRMWARE_23_PARTITIONS - set(orig_parts.keys()))
    if missing_arb:
        raise RuntimeError(
            f"ERROR: {label} OTA missing expected Pixel 10 hardware-ARB firmware partition(s): {missing_arb}!"
        )
    changed_arb = sorted(ARB_FIRMWARE_23_PARTITIONS & set(changed))
    if changed_arb:
        raise RuntimeError(
            f"ERROR: {label} modified Pixel 10 hardware-ARB firmware partition(s): {changed_arb}!"
        )

    # Reject injected delta old_partition_info (field 6) mismatch
    orig_old_info = set(orig_m.get("old_info_partitions", set()))
    signed_old_info = set(signed_m.get("old_info_partitions", set()))
    if signed_old_info != orig_old_info:
        raise RuntimeError(
            f"ERROR: {label} payload old_partition_info mismatch! "
            f"signed={sorted(signed_old_info)} != official={sorted(orig_old_info)}"
        )

    # Reject empty operations list on any non-zero-size partition
    signed_ops = signed_m.get("op_counts")
    if isinstance(signed_ops, dict):
        zero_op_parts = [
            pname
            for pname, (ssize, _, _) in sorted(signed_parts.items())
            if ssize > 0 and int(signed_ops.get(pname, 0)) <= 0
        ]
        if zero_op_parts:
            raise RuntimeError(
                f"ERROR: {label} payload has 0 InstallOperations on non-zero partition(s): {zero_op_parts}"
            )

    # Assert dynamic partition group definitions match official OTA (member order-insensitive) before verifying capacity
    orig_groups = orig_m.get("groups", {})
    signed_groups = signed_m.get("groups", {})
    norm_orig_groups = {k: (sz, sorted(ms)) for k, (sz, ms) in orig_groups.items()}
    norm_signed_groups = {k: (sz, sorted(ms)) for k, (sz, ms) in signed_groups.items()}
    if norm_signed_groups != norm_orig_groups:
        raise RuntimeError(
            f"ERROR: {label} dynamic partition group definition drifted! "
            f"signed={signed_groups} != official={orig_groups}"
        )

    # Assert Android 17 QPR2 SuperBlockDevice (DynamicPartitionMetadata.block_devices) parity
    orig_bdevs = orig_m.get("block_devices", {})
    signed_bdevs = signed_m.get("block_devices", {})
    if signed_bdevs != orig_bdevs:
        raise RuntimeError(
            f"ERROR: {label} SuperBlockDevice block_devices definition drifted! "
            f"signed={signed_bdevs} != official={orig_bdevs}"
        )

    # Verify super dynamic partition group capacity (members + estimated VAB COW)
    group_margins: dict[str, int] = {}
    for gname, (gsize, members) in signed_groups.items():
        if gsize <= 0 or not members:
            continue
        missing_members = [m for m in members if m not in signed_parts]
        if missing_members:
            raise RuntimeError(
                f"ERROR: {label} dynamic group {gname} references missing partition(s): {missing_members}"
            )
        used = sum(signed_parts[m][0] for m in members)
        cow = sum(signed_parts[m][2] for m in members)
        total = used + cow
        if total > gsize:
            raise RuntimeError(
                f"ERROR: {label} dynamic group {gname} overflow! "
                f"partitions({used:,} B) + est_cow({cow:,} B) = {total:,} B > group size {gsize:,} B"
            )
        group_margins[gname] = gsize - total

    return {
        "total_partitions": len(orig_parts),
        "unchanged_partitions": unchanged,
        "changed_partitions": changed,
        "group_margins": group_margins,
    }


def main(argv: list[str]) -> int:
    if len(argv) == 6 and argv[1] == "--audit-payload":
        orig_ota, signed_ota, label, mode = argv[2:6]
        if mode not in ("root", "rescue"):
            print(f"ERROR: Invalid mode {mode!r} (expected root or rescue)", file=sys.stderr)
            return 2
        try:
            orig_m = parse_ota_payload_manifest(orig_ota)
            signed_m = parse_ota_payload_manifest(signed_ota)
            res = audit_payload_manifest_pair(
                orig_m, signed_m, label=label, is_root=(mode == "root")
            )
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        margins = ", ".join(f"{k}={v // (1024 * 1024)} MiB free" for k, v in res["group_margins"].items())
        print(
            f"  [OK] {label} payload manifest: {res['unchanged_partitions']}/{res['total_partitions']} "
            f"partitions BIT-FOR-BIT identical (incl. all 23 firmware partitions), "
            f"changed={res['changed_partitions']}, super headroom: {margins or 'n/a'}"
        )
        return 0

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

    if res["common_commit_rebased"]:
        print(
            f"  [OK] Kernel release series/ABI match with verified upstream common commit rebase: "
            f"official={res['orig_rel']} <-> ci={res['ci_rel']}"
        )
    else:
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
