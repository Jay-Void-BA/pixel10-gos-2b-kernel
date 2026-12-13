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

            # sync_manifest.py MUST be included in BUILD_AFFECTING_SCRIPTS
            self.assertIn("sync_manifest.py", resolve_upstream.BUILD_AFFECTING_SCRIPTS)
            Path(tmp, "sync_manifest.py").write_text("# changed sync\n", encoding="utf-8")
            h4 = resolve_upstream.compute_scripts_sha8(tmp)
            self.assertNotEqual(h3, h4)

    def test_prior_manifest_404_continues_instead_of_breaking(self):
        rev_b = "f0e65494c1e10000000000000000000000000001"
        kp_sha_b = "038b57dbc62f58d2a7fb2e112694fe88727ed6cd"

        def fake_deref(repo, tag, allow_404=False):
            return kp_sha_b if tag == "2026120600" else None

        def fake_manifest_rev(tag, allow_404=False):
            # First prior tag returns 404 (None); second matches rev_b
            return {"2026120700": None, "2026120600": rev_b}.get(tag)

        with (
            mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref),
            mock.patch.object(resolve_upstream, "list_prior_manifest_tags", return_value=["2026120700", "2026120600"]),
            mock.patch.object(resolve_upstream, "fetch_manifest_laguna_rev", side_effect=fake_manifest_rev),
        ):
            ktag, ksha, mode = resolve_upstream.resolve_kernel_via_manifest("2026120800", rev_b)
            self.assertEqual(ktag, "2026120600")
            self.assertEqual(ksha, kp_sha_b)
            self.assertEqual(mode, "manifest-matched")

    def test_release_dedup_requires_matching_ksu_sha_in_body(self):
        old_ksu = "4fa3fc726a2f21a62c6a13601027ec32bdc2ff57"
        new_ksu = "fdd2012b811825045f757d6dc502707558f140f7"
        rev = "a" * 40
        kp_sha = "b" * 40
        tag = "muzel-2026120600-ksu-32767-12345678"

        # 1. release_exists must verify ksu_sha in release body (reject mismatch & missing)
        body_old = f"ksu_sha={old_ksu}\n"
        body_new = f"ksu_sha={new_ksu}\n"
        body_missing = "frankel_stable=2026120600\n"
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, f'{{"body": "{body_old.strip()}"}}')):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, f'{{"body": "{body_missing.strip()}"}}')):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, f'{{"body": "{body_new.strip()}"}}')):
            self.assertTrue(resolve_upstream.release_exists("o/r", tag, new_ksu))

        # 2. find_reusable_release must fail closed if body lacks ksu_sha=
        rel_missing_ksu = (
            f'[{{"draft": false, "tag_name": "{tag}", '
            f'"body": "prebuilt_kernel_rev={rev}\\nkernel_pixel_tag=2026120600\\nkernel_pixel_sha={kp_sha}\\n"}}]'
        )
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, rel_missing_ksu)):
            self.assertIsNone(
                resolve_upstream.find_reusable_release("o/r", rev, new_ksu, "32767", "12345678")
            )

    def test_ksu_version_validation_rejects_unicode_digits(self):
        self.assertTrue(resolve_upstream.is_valid_ksu_version("32767"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("32767²"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("٣٢٧٦٧"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("29999"))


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

    def test_v332_required_symbols_and_fsnotify_export_insertion(self):
        self.assertEqual(resolve_upstream.DEFAULT_KSU_SHA, "fdd2012b811825045f757d6dc502707558f140f7")
        self.assertEqual(resolve_upstream.DEFAULT_KSU_VERSION, "32767")
        for sym in ("fsnotify_destroy_group", "anon_inode_getfd", "mutex_trylock"):
            self.assertIn(sym, export_ksu_symbols.REQUIRED_SYMBOLS)
        self.assertEqual(export_ksu_symbols.PREFERRED_FILES["fsnotify_destroy_group"], "fs/notify/group.c")

        sample_group_c = (
            "void fsnotify_destroy_group(struct fsnotify_group *group)\n"
            "{\n"
            "\tfsnotify_group_stop_queueing(group);\n"
            "\tfsnotify_put_group(group);\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp, "group.c")
            fp.write_text(sample_group_c, encoding="utf-8")
            self.assertTrue(export_ksu_symbols.insert_export_in_c_file(fp, "fsnotify_destroy_group"))
            out = fp.read_text(encoding="utf-8")
            self.assertIn("EXPORT_SYMBOL_GPL(fsnotify_destroy_group);", out)

    def test_strip_if_zero_blocks(self):
        src = "#if 0\nEXPORT_SYMBOL(fake_sym);\n#endif\nEXPORT_SYMBOL(real_sym);\n"
        stripped = export_ksu_symbols.strip_if_zero_blocks(src)
        self.assertNotIn("fake_sym", stripped)
        self.assertIn("real_sym", stripped)

    def test_strip_if_zero_handles_if_1_else_and_early_return_ignores_if_0(self):
        src = "#if 1\nEXPORT_SYMBOL(live_sym);\n#else\nEXPORT_SYMBOL(dead_sym);\n#endif\n"
        stripped = export_ksu_symbols.strip_if_zero_blocks(src)
        self.assertIn("live_sym", stripped)
        self.assertNotIn("dead_sym", stripped)

        c_src = (
            "#if 0\nEXPORT_SYMBOL(foo_bar);\n#endif\n"
            "int foo_bar(void)\n{\n\treturn 0;\n}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp, "foo.c")
            fp.write_text(c_src, encoding="utf-8")
            self.assertTrue(export_ksu_symbols.insert_export_in_c_file(fp, "foo_bar"))
            out = fp.read_text(encoding="utf-8")
            self.assertIn("EXPORT_SYMBOL_GPL(foo_bar);", out)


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

    def test_rejects_workspace_root_dest_dot_and_src_escape_and_symlink_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            ws = outer / "ws"
            ws.mkdir()
            common = ws / "common"
            common.mkdir()
            (common / "good.txt").write_text("ok\n", encoding="utf-8")
            secret = outer / "secret.txt"
            secret.write_text("ORIGINAL_SECRET", encoding="utf-8")

            # 1. dest="." must be rejected (prevents shutil.rmtree(workspace))
            with self.assertRaises(RuntimeError):
                sync_manifest.ensure_within_workspace(ws, ".")

            # 2. src escaping proj_root must be rejected
            with self.assertRaises(RuntimeError):
                sync_manifest.apply_link_and_copy_files(
                    ws, "common", [{"src": "../../secret.txt", "dest": "leaked"}], []
                )
            with self.assertRaises(RuntimeError):
                sync_manifest.apply_link_and_copy_files(
                    ws, "common", [], [{"src": "../../secret.txt", "dest": "leaked_copy"}]
                )

            # 3. copyfile through a pre-existing leaf symlink must NEVER overwrite outside file
            os.symlink(secret, ws / "sneaky_link")
            sync_manifest.apply_link_and_copy_files(
                ws, "common", [], [{"src": "good.txt", "dest": "sneaky_link"}]
            )
            self.assertEqual(secret.read_text(encoding="utf-8"), "ORIGINAL_SECRET")
            self.assertFalse((ws / "sneaky_link").is_symlink())
            self.assertEqual((ws / "sneaky_link").read_text(encoding="utf-8"), "ok\n")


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

    def test_missing_ssh_keygen_raises_runtime_error(self):
        with mock.patch.object(check_allowed_signers.subprocess, "run", side_effect=FileNotFoundError("no ssh-keygen")):
            with self.assertRaises(RuntimeError) as ctx:
                check_allowed_signers.verify_allowed_signers(
                    REPO_ROOT / "keys" / "grapheneos_allowed_signers"
                )
            self.assertIn("ssh-keygen", str(ctx.exception))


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

    def test_release_regex_supports_future_6_19_and_cross_checks_build_info_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                orig_banner=b"Linux version 6.19.1-android18-1-g111111111111-muzel-4k (build)\x00",
                ci_banner=b"Linux version 6.19.1-android18-1-g111111111111-dirty-muzel-4k (build)\x00",
            )
            res = verify_phase2_parity.verify_parity(
                orig_kernel=orig_k,
                orig_dtbo=orig_dtbo,
                orig_dtb=orig_dtb,
                ci_dir=ci_dir,
                ota_ver="2026120600",
                allow_userland_reuse=False,
                decompress_fn=_raw_reader,
            )
            self.assertEqual(res["orig_rel"], "6.19.1-android18-1-g111111111111-muzel-4k")

            # Mismatched kernel_release in BUILD_INFO.txt must fail closed
            bi_path = ci_dir / "BUILD_INFO.txt"
            bi_path.write_text(
                bi_path.read_text(encoding="utf-8") + "kernel_release=6.18.99-wrong-muzel-4k\n",
                encoding="utf-8",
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
            self.assertIn("kernel_release", str(ctx.exception))

    def test_parse_avb_info_strict_fails_closed_on_missing_or_nonzero_flags_or_ril(self):
        sample_ok = (
            '    algorithm_type: Sha256Rsa4096,\n'
            '    rollback_index: 1796428800,\n'
            '    flags: 0,\n'
            '    rollback_index_location: 0,\n'
            '    public_key: "deadbeef",\n'
            '    partition_name: "boot",\n'
            '    flags: 0,\n'
        )
        parsed = verify_phase2_parity.parse_avb_info_text(sample_ok, "vbmeta.img")
        self.assertEqual(parsed["alg"], "Sha256Rsa4096")
        self.assertEqual(parsed["ri"], 1796428800)
        self.assertEqual(parsed["flags"], 0)
        self.assertEqual(parsed["ril"], 0)
        self.assertEqual(parsed["all_flags"], [0, 0])

        # Missing header flags must raise (prevents None == None vacuous pass)
        sample_missing = '    algorithm_type: None,\n    rollback_index: 0,\n    rollback_index_location: 0,\n'
        with self.assertRaises(RuntimeError):
            verify_phase2_parity.parse_avb_info_text(sample_missing, "init_boot.img")

        # Non-zero descriptor flags (e.g. HASHING_DISABLED=2) must fail strict audit
        sample_bad_desc = sample_ok[:-9] + '    flags: 2,\n'
        parsed_bad = verify_phase2_parity.parse_avb_info_text(sample_bad_desc, "vbmeta.img")
        self.assertEqual(parsed_bad["all_flags"], [0, 2])
        with self.assertRaises(RuntimeError):
            verify_phase2_parity.assert_avb_zero_flags(parsed_bad, "vbmeta.img")

    def test_audit_ota_payload_manifests_catches_firmware_tamper_and_super_overflow(self):
        base_parts = {
            "abl": (3268608, "aa" * 32, 0),
            "modem": (191406080, "bb" * 32, 0),
            "pvmfw": (1048576, "cc" * 32, 0),
            "boot": (67108864, "11" * 32, 0),
            "dtbo": (16777216, "22" * 32, 0),
            "init_boot": (8388608, "33" * 32, 0),
            "vendor_kernel_boot": (67108864, "44" * 32, 0),
            "system_dlkm": (12079104, "55" * 32, 9_000_000),
            "vendor_dlkm": (38395904, "66" * 32, 18_000_000),
            "system": (1687474176, "77" * 32, 1_100_000_000),
            "vendor_boot": (67108864, "88" * 32, 0),
            "vbmeta": (8192, "99" * 32, 0),
        }
        orig_m = {
            "max_timestamp": 1796535492,
            "security_patch_level": "2026-12-05",
            "partitions": dict(base_parts),
            "groups": {"google_dynamic_partitions": (8_527_020_032, ["system", "system_dlkm", "vendor_dlkm"])},
        }
        # Clean rescue modifies ONLY system, vendor_boot, vbmeta
        resc_m = {
            "max_timestamp": 1796535492,
            "security_patch_level": "2026-12-05",
            "partitions": {
                **base_parts,
                "system": (1687474176, "f1" * 32, 1_120_000_000),
                "vendor_boot": (67108864, "f2" * 32, 0),
                "vbmeta": (8192, "f3" * 32, 0),
            },
            "groups": orig_m["groups"],
        }
        verify_phase2_parity.audit_payload_manifest_pair(orig_m, resc_m, label="rescue", is_root=False)

        # Tampering abl (hardware ARB firmware) must fail closed
        tampered_fw = {**resc_m, "partitions": {**resc_m["partitions"], "abl": (3268608, "ff" * 32, 0)}}
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, tampered_fw, label="root", is_root=True)
        self.assertIn("abl", str(ctx.exception))

        # Timestamp drift must fail closed
        tampered_ts = {**resc_m, "max_timestamp": 1796535400}
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, tampered_ts, label="rescue", is_root=False)
        self.assertIn("max_timestamp", str(ctx.exception))

        # Super dynamic partition + COW overflow must fail closed
        overflow_super = {
            **resc_m,
            "groups": {"google_dynamic_partitions": (1_000_000_000, ["system", "system_dlkm", "vendor_dlkm"])},
        }
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, overflow_super, label="root", is_root=True)
        self.assertIn("google_dynamic_partitions", str(ctx.exception))


class TestRepoShellAntiBrickGuards(unittest.TestCase):
    def test_zero_find_pipe_grep_q_across_scripts_and_workflows(self):
        import re

        rx = re.compile(r"\bfind\b[^\n|]*\|\s*grep\s+[^\n]*-[a-zA-Z]*q")
        hits = []
        for pattern in ("scripts/*.sh", ".github/workflows/*.yml", ".github/workflows/*.yaml"):
            for fp in sorted(REPO_ROOT.glob(pattern)):
                for lineno, line in enumerate(fp.read_text(encoding="utf-8").splitlines(), 1):
                    if line.lstrip().startswith("#"):
                        continue
                    if rx.search(line):
                        hits.append(f"{fp.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
        self.assertEqual(hits, [], f"SIGPIPE-prone `find | grep -q` found: {hits}")

    def test_verify_and_package_asserts_kernelsu_version_and_clean_heredoc(self):
        txt = (REPO_ROOT / "scripts" / "verify_and_package.sh").read_text(encoding="utf-8")
        self.assertIn("welcome to KernelSU version ", txt)
        # Ensure BUILD_INFO.txt heredoc contains no $(...) command substitutions
        import re

        m = re.search(r'cat > "\$\{OUT_DIR\}/BUILD_INFO\.txt" <<EOF\n(.*?)\nEOF', txt, re.S)
        self.assertIsNotNone(m, "BUILD_INFO.txt heredoc not found")
        self.assertNotIn("$(", m.group(1), "Command substitution inside heredoc suppresses set -e!")


if __name__ == "__main__":
    unittest.main()
