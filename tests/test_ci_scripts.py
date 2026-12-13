#!/usr/bin/env python3
"""Unit tests for CI automation scripts (resolve_upstream.py, patch_ksu_mte.py,
export_ksu_symbols.py, sync_manifest.py, check_allowed_signers.py, and
verify_phase2_parity.py). Runs fully offline with mocked HTTP calls."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_allowed_signers  # noqa: E402
import export_ksu_symbols  # noqa: E402
import patch_ksu_mte  # noqa: E402
import resolve_upstream  # noqa: E402
import sync_manifest  # noqa: E402
import verify_phase2_parity  # noqa: E402


SAMPLE_MANIFEST_618 = """<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <project path="device/google/laguna-kernels/6.18" name="device_google_laguna-kernels_6.18" revision="{rev}" />
  <project path="device/google/pixel-kernels/6.18" name="device_google_pixel-kernels_6.18" revision="46ce02b1cbd27e10e7965aba63e078cb45f6f315" />
</manifest>
"""

SAMPLE_MANIFEST_619 = """<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <project path="device/google/laguna-kernels/6.19" name="device_google_laguna-kernels_6.19" revision="1111111111111111111111111111111111111111" />
</manifest>
"""


class TestResolveUpstream(unittest.TestCase):
    def test_accepts_non_00_hotfix_tags(self):
        self.assertTrue(resolve_upstream.TAG_RE.match("2026120501"))
        self.assertTrue(resolve_upstream.TAG_RE.match("2026120502"))
        self.assertFalse(resolve_upstream.TAG_RE.match("202612050"))
        self.assertFalse(resolve_upstream.TAG_RE.match("2026120500a"))

    def test_parse_laguna_kernel_rev_only_tracks_laguna(self):
        rev = "ad001e00dbff489978f005bb722dd38fed9f87a6"
        xml = SAMPLE_MANIFEST_618.format(rev=rev)
        self.assertEqual(resolve_upstream.parse_laguna_kernel_rev(xml, "2026113000"), rev)

    def test_parse_laguna_major_kernel_jump_fails_closed(self):
        with self.assertRaises(RuntimeError) as ctx:
            resolve_upstream.parse_laguna_kernel_rev(SAMPLE_MANIFEST_619, "2027050100")
        self.assertIn("MAJOR KERNEL BRANCH CHANGE", str(ctx.exception))
        self.assertIn("device_google_laguna-kernels_6.19", str(ctx.exception))

    def test_midweek_hotfix_walks_back_without_alpha_contamination(self):
        # Scenario: Tue=2026120400 (new kernel rev_b, kernel_pixel tagged),
        # Wed=2026120450 (Alpha rev_alpha, kernel_pixel tagged),
        # Thu=2026120501 (Stable userland hotfix on rev_b, NO kernel_pixel tag).
        rev_b = "f0e65494c1e10000000000000000000000000001"
        rev_alpha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        kp_sha_b = "038b57dbc62f58d2a7fb2e112694fe88727ed6cd"

        def fake_deref(repo, tag, allow_404=False):
            if tag == "2026120501":
                return None
            if tag == "2026120400":
                return kp_sha_b
            return None

        def fake_prior(target, limit=10):
            return ["2026120400", "2026113000"]

        def fake_manifest_rev(tag, allow_404=False):
            return {"2026120400": rev_b, "2026113000": rev_alpha}.get(tag)

        with (
            mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref),
            mock.patch.object(resolve_upstream, "list_prior_manifest_tags", side_effect=fake_prior),
            mock.patch.object(resolve_upstream, "fetch_manifest_laguna_rev", side_effect=fake_manifest_rev),
        ):
            ktag, ksha, mode = resolve_upstream.resolve_kernel_via_manifest("2026120501", rev_b)
            self.assertEqual(ktag, "2026120400")
            self.assertEqual(ksha, kp_sha_b)
            self.assertEqual(mode, "manifest-matched")

    def test_alpha_tag_never_selected_when_rev_differs(self):
        rev_stable = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        rev_other = "cccccccccccccccccccccccccccccccccccccccc"

        with (
            mock.patch.object(resolve_upstream, "deref_tag_sha", return_value=None),
            mock.patch.object(resolve_upstream, "list_prior_manifest_tags", return_value=["2026120400"]),
            mock.patch.object(resolve_upstream, "fetch_manifest_laguna_rev", return_value=rev_other),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                resolve_upstream.resolve_kernel_via_manifest("2026120500", rev_stable)
            self.assertIn("Fail-Closed", str(ctx.exception))

    def test_scripts_sha8_uses_explicit_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            for fn in resolve_upstream.BUILD_AFFECTING_SCRIPTS:
                Path(tmp, fn).write_text(f"# {fn}\n", encoding="utf-8")
            h1 = resolve_upstream.compute_scripts_sha8(tmp)

            # Adding/editing non-build scripts MUST NOT alter scripts_sha8
            Path(tmp, "resolve_upstream.py").write_text("# changed\n", encoding="utf-8")
            Path(tmp, "offline_patch_ota.sh").write_text("# changed\n", encoding="utf-8")
            h2 = resolve_upstream.compute_scripts_sha8(tmp)
            self.assertEqual(h1, h2)

            # Editing a build-affecting script MUST alter scripts_sha8
            Path(tmp, "patch_ksu_mte.py").write_text("# updated patch\n", encoding="utf-8")
            h3 = resolve_upstream.compute_scripts_sha8(tmp)
            self.assertNotEqual(h1, h3)


class TestPatchKsuMte(unittest.TestCase):
    def test_catches_both_untagged_addr_and_untagged_addr_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text("unsigned long x = untagged_addr(p);\n", encoding="utf-8")
            Path(tmp, "b.c").write_text("unsigned long y = untagged_addr_remote(mm, p);\n", encoding="utf-8")
            Path(tmp, "ok.c").write_text("unsigned long z = (unsigned long)p;\n", encoding="utf-8")
            found = patch_ksu_mte.find_forbidden_untagged_calls(tmp)
            self.assertEqual(len(found), 2)
            self.assertTrue(any("a.c:1:" in item for item in found))
            self.assertTrue(any("b.c:1:" in item for item in found))


class TestExportKsuSymbols(unittest.TestCase):
    def test_unused_symbols_removed_and_618_paths_fixed(self):
        for removed in ("kallsyms_on_each_match_symbol", "ksys_unshare", "security_inode_getsecid", "vfs_getattr"):
            self.assertNotIn(removed, export_ksu_symbols.REQUIRED_SYMBOLS)
        self.assertEqual(export_ksu_symbols.PREFERRED_FILES["bpf_get_btf_vmlinux"], "kernel/bpf/verifier.c")
        self.assertEqual(export_ksu_symbols.PREFERRED_FILES["current_is_single_threaded"], "lib/is_single_threaded.c")
        self.assertEqual(export_ksu_symbols.PREFERRED_FILES["set_cred_ucounts"], "kernel/cred.c")

    def test_strip_if_zero_blocks(self):
        src = "#if 0\nEXPORT_SYMBOL(fake_sym);\n#endif\nEXPORT_SYMBOL(real_sym);\n"
        stripped = export_ksu_symbols.strip_if_zero_blocks(src)
        self.assertNotIn("fake_sym", stripped)
        self.assertIn("real_sym", stripped)


SAMPLE_AOSP_MANIFEST = """<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <remote name="aosp" fetch="https://android.googlesource.com/" />
  <remote name="grapheneos" fetch="https://github.com/GrapheneOS/" />
  <default remote="aosp" />
  <project name="kernel_build" path="build/kernel" remote="grapheneos" revision="5720ea70c1823c44acb7703edc68be3946312880" upstream="refs/heads/17" dest-branch="refs/heads/17" groups="dependencies,ddk">
    <linkfile dest="MODULE.bazel" src="kleaf/bzlmod/bazel.MODULE.bazel" />
  </project>
  <project name="kernel_common-6.18" path="common" remote="grapheneos" revision="58c6344cf6c2103321b60b3bc50c5e5a6db7e6e5" upstream="refs/heads/17-muzel" dest-branch="refs/heads/17-muzel" groups="dependencies">
    <linkfile dest=".clang-format" src=".clang-format" />
    <linkfile dest="aosp" src="." />
  </project>
  <project name="platform/external/dtc" path="external/dtc" revision="b1b38550eb3c0df409295aa93560356e12c7fb7d" upstream="main-kernel-2026" dest-branch="main-kernel-2026" groups="dependencies,ddk" />
</manifest>
"""


class TestSyncManifest(unittest.TestCase):
    def test_partition_manifest_moves_only_missing_grapheneos_branches(self):
        checked = []

        def fake_checker(url, ref):
            checked.append((url, ref))
            return ref != "refs/heads/17-muzel"

        sanitized, direct = sync_manifest.partition_manifest(SAMPLE_AOSP_MANIFEST, branch_checker=fake_checker)
        # Must NEVER probe AOSP remote (avoids HTTP 429)
        self.assertEqual(len(checked), 2)
        self.assertTrue(all("github.com/GrapheneOS/" in u for u, _ in checked))
        # Only kernel_common-6.18 moved to direct SHA fetch with linkfiles intact
        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0]["path"], "common")
        self.assertEqual(direct[0]["revision"], "58c6344cf6c2103321b60b3bc50c5e5a6db7e6e5")
        self.assertEqual(len(direct[0]["linkfiles"]), 2)
        # Sanitized manifest keeps kernel_build & AOSP dtc, drops common
        self.assertNotIn("kernel_common-6.18", sanitized)
        self.assertIn("kernel_build", sanitized)
        self.assertIn("platform/external/dtc", sanitized)

    def test_apply_linkfiles_and_path_traversal_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            common = ws / "common"
            common.mkdir()
            (common / ".clang-format").write_text("style\n", encoding="utf-8")
            sync_manifest.apply_link_and_copy_files(
                ws,
                "common",
                [{"src": ".clang-format", "dest": ".clang-format"}, {"src": ".", "dest": "aosp"}],
                [],
            )
            self.assertEqual(os.readlink(ws / "aosp"), "common")
            self.assertEqual(os.readlink(ws / ".clang-format"), "common/.clang-format")

            with self.assertRaises(RuntimeError):
                sync_manifest.apply_link_and_copy_files(
                    ws, "common", [{"src": ".clang-format", "dest": "../escape"}], []
                )


class TestAllowedSigners(unittest.TestCase):
    def test_repo_allowed_signers_matches_official_grapheneos_keys(self):
        result = check_allowed_signers.verify_allowed_signers(
            REPO_ROOT / "keys" / "grapheneos_allowed_signers"
        )
        self.assertEqual(
            result["sha256"],
            "e961fb1f44a4c069ca44d311a98ebecf2dc7fee39d5485629b8d66ec8bec98b3",
        )
        self.assertEqual(
            set(result["fingerprints"]),
            {
                "SHA256:76bgcCAUVFSZK6VuQm/f1VyzoXGATL7R9ib+b8RIzDc",
                "SHA256:AhgHif0mei+9aNyKLfMZBh2yptHdw/aN7Tlh/j2eFwM",
            },
        )

    def test_rejects_legacy_single_key_file(self):
        legacy = (
            "contact@grapheneos.org ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "allowed_signers")
            p.write_text(legacy, encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check_allowed_signers.verify_allowed_signers(p)

    def test_rejects_injected_rogue_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "allowed_signers")
            p.write_text(
                check_allowed_signers.OFFICIAL_ALLOWED_SIGNERS
                + "attacker@example.com ssh-ed25519 "
                + "AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE\n",
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                check_allowed_signers.verify_allowed_signers(p)

    def test_rejects_non_utf8_file_with_runtime_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "allowed_signers")
            p.write_bytes(b"\xff\xfe\x00\x01")
            with self.assertRaises(RuntimeError):
                check_allowed_signers.verify_allowed_signers(p)


def _raw_reader(path: str | Path) -> bytes:
    return Path(path).read_bytes()


class TestVerifyPhase2Parity(unittest.TestCase):
    def _build_fixture(
        self,
        tmp: Path,
        *,
        orig_banner: bytes = b"Linux version 6.18.66-android17-6-g2938dcca8d10-muzel-4k (build)\x00",
        ci_banner: bytes = b"Linux version 6.18.66-android17-6-g2938dcca8d10-dirty-muzel-4k (build)\x00",
        orig_extra: bytes = b"A",
        official_img_sha: str | None = "AUTO",
        orig_dtbo: bytes = b"DTBO_BYTES",
        ci_dtbo: bytes = b"DTBO_BYTES",
        orig_dtb: bytes = b"DTB_BYTES",
        ci_dtb: bytes = b"DTB_BYTES",
        ci_stable: str = "2026120600",
        use_real_lz4: bool = False,
    ):
        orig_k = tmp / "orig_kernel.img"
        orig_dtbo_p = tmp / "orig_dtbo.img"
        orig_dtb_p = tmp / "orig_dtb.img"
        ci_dir = tmp / "ci"
        ci_dir.mkdir()

        def encode(data: bytes) -> bytes:
            if use_real_lz4:
                return subprocess.check_output(["lz4", "-l", "-c"], input=data)
            return data

        orig_k_bytes = encode(orig_banner + orig_extra)
        orig_k.write_bytes(orig_k_bytes)
        (ci_dir / "Image.lz4").write_bytes(encode(ci_banner))
        orig_dtbo_p.write_bytes(orig_dtbo)
        (ci_dir / "dtbo.img").write_bytes(ci_dtbo)
        orig_dtb_p.write_bytes(orig_dtb)
        (ci_dir / "dtb.img").write_bytes(ci_dtb)

        lines = [f"frankel_stable={ci_stable}"]
        if official_img_sha == "AUTO":
            lines.append(f"official_image_lz4_sha256={hashlib.sha256(orig_k_bytes).hexdigest()}")
        elif official_img_sha is not None:
            lines.append(f"official_image_lz4_sha256={official_img_sha}")
        (ci_dir / "BUILD_INFO.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return orig_k, orig_dtbo_p, orig_dtb_p, ci_dir

    def test_passes_when_release_official_image_dtbo_dtb_all_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(Path(tmp))
            res = verify_phase2_parity.verify_parity(
                orig_kernel=orig_k,
                orig_dtbo=orig_dtbo,
                orig_dtb=orig_dtb,
                ci_dir=ci_dir,
                ota_ver="2026120600",
                allow_userland_reuse=False,
                decompress_fn=_raw_reader,
            )
            self.assertEqual(res["orig_rel"], "6.18.66-android17-6-g2938dcca8d10-muzel-4k")
            self.assertTrue(res["official_image_verified"])

    def test_real_lz4_roundtrip_when_lz4_available(self):
        if not shutil.which("lz4"):
            self.skipTest("lz4 binary not installed in this environment")
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(Path(tmp), use_real_lz4=True)
            res = verify_phase2_parity.verify_parity(
                orig_kernel=orig_k,
                orig_dtbo=orig_dtbo,
                orig_dtb=orig_dtb,
                ci_dir=ci_dir,
                ota_ver="2026120600",
                allow_userland_reuse=False,
            )
            self.assertTrue(res["official_image_verified"])

    def test_catches_vendor_module_only_update_when_release_dtbo_dtb_identical(self):
        # Simulates 2026113000 vs 2026120400: identical kernel_release, dtbo, dtb,
        # but different upstream prebuilt Image.lz4!
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                official_img_sha="0" * 64,
                ci_stable="2026113000",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120400",
                    allow_userland_reuse=True,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("official_image_lz4_sha256", str(ctx.exception))

    def test_catches_dtb_drift_even_when_dtbo_identical(self):
        # Simulates 2026120600 vs 2026121000: dtbo identical, dtb changed!
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                orig_dtb=b"DTB_NEW_2026121000",
                ci_dtb=b"DTB_OLD_2026120600",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120600",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("dtb.img", str(ctx.exception))

    def test_userland_reuse_fails_closed_without_official_image_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                official_img_sha=None,
                ci_stable="2026113000",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120400",
                    allow_userland_reuse=True,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("official_image_lz4_sha256", str(ctx.exception))

    def test_exact_version_allows_legacy_build_info_without_official_image_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                official_img_sha=None,
                ci_stable="2026113000",
            )
            res = verify_phase2_parity.verify_parity(
                orig_kernel=orig_k,
                orig_dtbo=orig_dtbo,
                orig_dtb=orig_dtb,
                ci_dir=ci_dir,
                ota_ver="2026113000",
                allow_userland_reuse=False,
                decompress_fn=_raw_reader,
            )
            self.assertFalse(res["official_image_verified"])

    def test_fails_closed_when_frankel_stable_and_official_image_both_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                official_img_sha=None,
                ci_stable="unknown",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120400",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("official_image_lz4_sha256", str(ctx.exception))

    def test_fails_closed_on_cross_version_when_allow_reuse_is_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                official_img_sha="AUTO",
                ci_stable="2026120600",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120800",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("allow-userland-only-reuse", str(ctx.exception))

    def test_missing_orig_dtb_raises_runtime_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(Path(tmp))
            orig_dtb.unlink()
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026120600",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("Missing required file", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
