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
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_allowed_signers  # noqa: E402
import cnb_publish_release  # noqa: E402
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
        req_names = [
            "Image.lz4",
            "dtb.img",
            "dtbo.img",
            "kernelsu.ko",
            "ksuinit-aarch64",
            "signed-modules.tar.zst",
            "signing_key.x509",
            "muzel.config",
            "KSU_SYMBOL_AUDIT.txt",
            "BUILD_INFO.txt",
            "SHA256SUMS.txt",
        ]
        assets_11 = [{"name": n, "state": "uploaded", "size": 1024} for n in req_names]
        assets_5 = assets_11[:5]

        import json

        def _rel_json(body: str, assets=None, *, tag_name=tag, draft=False, prerelease=False) -> str:
            payload = {
                "tag_name": tag_name,
                "draft": draft,
                "prerelease": prerelease,
                "body": body,
            }
            if assets is not ...:
                payload["assets"] = assets_11 if assets is None else assets
            return json.dumps(payload)

        # 1. release_exists must verify ksu_sha, prebuilt_kernel_rev, kernel_pixel_sha, and all 11 uploaded assets
        body_old = f"prebuilt_kernel_rev={rev}\nkernel_pixel_sha={kp_sha}\nksu_sha={old_ksu}\nksu_version=32767\n"
        body_new = f"prebuilt_kernel_rev={rev}\nkernel_pixel_sha={kp_sha}\nksu_sha={new_ksu}\nksu_version=32767\n"
        body_missing_ksu = f"prebuilt_kernel_rev={rev}\nkernel_pixel_sha={kp_sha}\nksu_version=32767\n"
        body_missing_rev = f"kernel_pixel_sha={kp_sha}\nksu_sha={new_ksu}\nksu_version=32767\n"
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_old))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_missing_ksu))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_missing_rev))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets=assets_5))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new))):
            self.assertTrue(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))

        # 2. Fail-closed on missing/None/dict assets, fake asset names, non-uploaded/zero-size, prerelease, manual mismatch
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets=...))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, json.dumps({"tag_name": tag, "body": body_new, "assets": None}))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets={}))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        fake_11 = [{"name": f"asset_{i}", "state": "uploaded", "size": 1024} for i in range(11)]
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets=fake_11))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        starter_assets = [dict(a, state="starter") if a["name"] == "Image.lz4" else a for a in assets_11]
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets=starter_assets))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        zero_assets = [dict(a, size=0) if a["name"] == "SHA256SUMS.txt" else a for a in assets_11]
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, assets=zero_assets))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new, prerelease=True))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        # Missing or empty tag_name must fail closed (never skip tag check)
        with mock.patch.object(
            resolve_upstream,
            "http_get",
            return_value=(200, json.dumps({"draft": False, "prerelease": False, "body": body_new, "assets": assets_11})),
        ):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, rev, kp_sha))
        # manual expected_prebuilt_rev must NOT skip body check when body contains a 40-char SHA
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_new))):
            self.assertFalse(resolve_upstream.release_exists("o/r", tag, new_ksu, "manual", kp_sha))
        body_manual = f"prebuilt_kernel_rev=manual\nkernel_pixel_sha={kp_sha}\nksu_sha={new_ksu}\nksu_version=32767\n"
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, _rel_json(body_manual))):
            self.assertTrue(resolve_upstream.release_exists("o/r", tag, new_ksu, "manual", kp_sha))

        # 3. find_reusable_release must fail closed on missing ksu_sha, missing/partial/fake assets, prerelease, wrong prefix, tag/body mismatch
        good_body = f"prebuilt_kernel_rev={rev}\nkernel_pixel_tag=2026120600\nkernel_pixel_sha={kp_sha}\nksu_sha={new_ksu}\nksu_version=32767\n"
        bad_cases = [
            {"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": f"prebuilt_kernel_rev={rev}\nkernel_pixel_tag=2026120600\nkernel_pixel_sha={kp_sha}\nksu_version=32767\n"},
            {"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_5, "body": good_body},
            {"draft": False, "prerelease": False, "tag_name": tag, "body": good_body},  # missing assets key
            {"draft": False, "prerelease": True, "tag_name": tag, "assets": assets_11, "body": good_body},
            {"draft": False, "prerelease": False, "tag_name": "evil-2026120600-ksu-32767-12345678", "assets": assets_11, "body": good_body},
            {"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": good_body.replace("2026120600", "2026121600")},
            {"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": good_body.replace("ksu_version=32767", "ksu_version=99999")},
        ]
        for rel_item in bad_cases:
            with mock.patch.object(resolve_upstream, "http_get", return_value=(200, json.dumps([rel_item]))):
                self.assertIsNone(
                    resolve_upstream.find_reusable_release("o/r", rev, new_ksu, "32767", "12345678"),
                    f"Expected None for bad release item: {rel_item}",
                )
        good_rel = [{"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": good_body}]
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, json.dumps(good_rel))):
            found = resolve_upstream.find_reusable_release("o/r", rev, new_ksu, "32767", "12345678")
            self.assertIsNotNone(found)
            self.assertEqual(found["release_tag"], tag)
            self.assertEqual(found["kernel_pixel_tag"], "2026120600")

    def test_manifest_fetch_prefers_raw_github_and_survives_api_rate_limit(self):
        rev = "ad001e00dbff489978f005bb722dd38fed9f87a6"
        xml = SAMPLE_MANIFEST_618.format(rev=rev)
        calls = []

        def fake_http_get(url, headers=None, allow_404=False):
            calls.append(url)
            if "api.github.com" in url:
                raise RuntimeError("HTTP 403 rate limit exceeded")
            return 200, xml

        with mock.patch.object(resolve_upstream, "http_get", side_effect=fake_http_get):
            got = resolve_upstream.fetch_manifest_laguna_rev("2026121600")
        self.assertEqual(got, rev)
        self.assertTrue(calls)
        self.assertIn("raw.githubusercontent.com/GrapheneOS/platform_manifest/refs/tags/2026121600/default.xml", calls[0])
        self.assertFalse(any("api.github.com" in u for u in calls))

    def test_deref_tag_sha_uses_git_ls_remote_without_github_api(self):
        peeled = "5871912171b8997ef808c48d019db4203bd2cf06"
        tag_obj = "92cf4c31491b85da6e18899fa82082200eb14675"

        def fake_http_get(url, headers=None, allow_404=False):
            raise AssertionError(f"unexpected HTTP call: {url}")

        def fake_run_bounded(cmd, *, timeout, cwd=None, capture_output=False):
            self.assertIn("ls-remote", cmd)
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=f"{tag_obj}\trefs/tags/2026121600\n{peeled}\trefs/tags/2026121600^{{}}\n",
                stderr="",
            )

        with (
            mock.patch.object(resolve_upstream, "http_get", side_effect=fake_http_get),
            mock.patch.object(resolve_upstream, "run_bounded", side_effect=fake_run_bounded),
        ):
            self.assertEqual(
                resolve_upstream.deref_tag_sha("GrapheneOS/kernel_pixel", "2026121600"),
                peeled,
            )

    def test_deref_tag_sha_globs_peeled_ref_and_never_returns_tag_object_sha(self):
        tag_obj = "92cf4c31491b85da6e18899fa82082200eb14675"
        commit_sha = "5871912171b8997ef808c48d019db4203bd2cf06"
        seen = []

        def fake_run_bounded(cmd, *, timeout, cwd=None, capture_output=False):
            seen.append(cmd[-1])
            # Real git ls-remote with exact pattern `refs/tags/X` only prints the
            # annotated tag object; only the glob `refs/tags/X*` (or `^{}`)
            # returns the peeled commit line. Simulate that exactly.
            pattern = cmd[-1]
            if pattern.endswith("^{}"):
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{commit_sha}\trefs/tags/2026121600^{{}}\n", stderr="")
            if pattern.endswith("*"):
                return subprocess.CompletedProcess(
                    cmd, 0,
                    stdout=f"{tag_obj}\trefs/tags/2026121600\n{commit_sha}\trefs/tags/2026121600^{{}}\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{tag_obj}\trefs/tags/2026121600\n", stderr="")

        with mock.patch.object(resolve_upstream, "run_bounded", side_effect=fake_run_bounded):
            got = resolve_upstream.deref_tag_sha("GrapheneOS/kernel_pixel", "2026121600")
        self.assertEqual(got, commit_sha)
        self.assertTrue(any(pat.endswith("*") for pat in seen), f"expected glob pattern, saw {seen}")

    def test_list_prior_manifest_tags_falls_back_to_git_ls_remote(self):
        out = (
            "1" * 40 + "\trefs/tags/2026121600\n"
            "2" * 40 + "\trefs/tags/2026121200\n"
            "3" * 40 + "\trefs/tags/2026120400\n"
            "4" * 40 + "\trefs/tags/TQ3A.230605.012.2023061400\n"
        )

        def fake_http_get(url, headers=None, allow_404=False):
            raise RuntimeError("HTTP 403 rate limit exceeded")

        def fake_run_bounded(cmd, *, timeout, cwd=None, capture_output=False):
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        with (
            mock.patch.object(resolve_upstream, "http_get", side_effect=fake_http_get),
            mock.patch.object(resolve_upstream, "run_bounded", side_effect=fake_run_bounded),
        ):
            tags = resolve_upstream.list_prior_manifest_tags("2026121600", limit=10)
        self.assertEqual(tags, ["2026121200", "2026120400"])

    def test_release_lookups_fail_closed_but_survive_github_api_rate_limit(self):
        def rate_limited(*args, **kwargs):
            raise RuntimeError("HTTP 403 rate limit exceeded")

        with mock.patch.object(resolve_upstream, "http_get", side_effect=rate_limited):
            # Must not raise: CNB build has no GITHUB_TOKEN, so dedup checks must
            # degrade to "not found" (fail-closed -> build proceeds) instead of crash.
            self.assertFalse(resolve_upstream.release_exists("o/r", "tag", "a" * 40, "b" * 40, "c" * 40))
            self.assertIsNone(
                resolve_upstream.find_reusable_release("o/r", "b" * 40, "a" * 40, "32767", "12345678")
            )
            self.assertEqual(resolve_upstream.fetch_latest_ksu_release(), "unknown")

    def test_ksu_version_validation_rejects_unicode_digits(self):
        self.assertTrue(resolve_upstream.is_valid_ksu_version("32767"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("32767²"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("٣٢٧٦٧"))
        self.assertFalse(resolve_upstream.is_valid_ksu_version("29999"))

    def test_kernel_pixel_tag_regex_and_kernel_tag_re_non_truncation(self):
        # OS/manifest version regex remains strictly 10 digits
        self.assertIsNotNone(resolve_upstream.TAG_RE.fullmatch("2026122600"))
        self.assertIsNone(resolve_upstream.TAG_RE.fullmatch("2026122600-muzel"))

        # kernel_pixel tag regex strictly accepts <10 digits> or <10 digits>-muzel only
        self.assertIsNotNone(resolve_upstream.KERNEL_PIXEL_TAG_RE.fullmatch("2026121600"))
        self.assertIsNotNone(resolve_upstream.KERNEL_PIXEL_TAG_RE.fullmatch("2026122600-muzel"))
        for bad in (
            "2026122600-spacecraft",
            "2026122600-muzel2",
            "2026122600-muzel-extra",
            "202612260-muzel",
            "2026122600-",
            "2026122600-MUZEL",
            "2026122600-muzel\n",
        ):
            self.assertIsNone(
                resolve_upstream.KERNEL_PIXEL_TAG_RE.fullmatch(bad),
                f"Expected KERNEL_PIXEL_TAG_RE to reject {bad!r}",
            )

        # KERNEL_TAG_RE must NOT truncate `-muzel` at `-` and must reject `-spacecraft` / extra suffixes
        m_muzel = resolve_upstream.KERNEL_TAG_RE.search("foo=1\nkernel_pixel_tag=2026122600-muzel\nbar=2\n")
        self.assertIsNotNone(m_muzel)
        self.assertEqual(m_muzel.group(1), "2026122600-muzel")

        m_legacy = resolve_upstream.KERNEL_TAG_RE.search("kernel_pixel_tag=2026121600\n")
        self.assertIsNotNone(m_legacy)
        self.assertEqual(m_legacy.group(1), "2026121600")

        for bad_line in (
            "kernel_pixel_tag=2026122600-spacecraft\n",
            "kernel_pixel_tag=2026122600-muzel-extra\n",
            "kernel_pixel_tag=2026122600-muzel2\n",
            "kernel_pixel_tag=2026122600_bad\n",
        ):
            self.assertIsNone(
                resolve_upstream.KERNEL_TAG_RE.search(bad_line),
                f"Expected KERNEL_TAG_RE to reject {bad_line!r}",
            )

    def test_resolve_kernel_pixel_tag_prefers_muzel_falls_back_to_legacy_and_ignores_spacecraft(self):
        sha_muzel = "1" * 40
        sha_legacy = "2" * 40
        sha_spacecraft = "3" * 40
        probed: list[str] = []

        def fake_deref_both(repo, tag, allow_404=False):
            probed.append(tag)
            return {"2026122600-muzel": sha_muzel, "2026122600": sha_legacy}.get(tag)

        with mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref_both):
            self.assertEqual(resolve_upstream.resolve_kernel_pixel_tag("2026122600"), ("2026122600-muzel", sha_muzel))
        self.assertEqual(probed, ["2026122600-muzel"])

        probed.clear()

        def fake_deref_legacy(repo, tag, allow_404=False):
            probed.append(tag)
            return {"2026121600": sha_legacy}.get(tag)

        with mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref_legacy):
            self.assertEqual(resolve_upstream.resolve_kernel_pixel_tag("2026121600"), ("2026121600", sha_legacy))
        self.assertEqual(probed, ["2026121600-muzel", "2026121600"])

        # Realistic git ls-remote glob output containing ONLY `-spacecraft` must NEVER match bare or `-muzel`
        def fake_ls_remote(repo_url, pattern, *, timeout=60):
            if pattern == "refs/tags/2026122600-muzel*":
                return ""
            if pattern == "refs/tags/2026122600*":
                return (
                    f"{'9' * 40}\trefs/tags/2026122600-spacecraft\n"
                    f"{sha_spacecraft}\trefs/tags/2026122600-spacecraft^{{}}\n"
                )
            return ""

        with mock.patch.object(resolve_upstream, "git_ls_remote_tags", side_effect=fake_ls_remote):
            self.assertIsNone(resolve_upstream.resolve_kernel_pixel_tag("2026122600"))

        with self.assertRaises(ValueError):
            resolve_upstream.resolve_kernel_pixel_tag("2026122600-muzel")

    def test_main_auto_and_manual_2026122600_muzel_and_rejects_spacecraft(self):
        kp_sha = "a" * 40
        laguna_rev = "b" * 40
        scripts_sha8 = resolve_upstream.compute_scripts_sha8(str(REPO_ROOT / "scripts"))
        expected_release_tag = f"muzel-2026122600-ksu-{resolve_upstream.DEFAULT_KSU_VERSION}-{scripts_sha8}"
        self.assertIsNotNone(resolve_upstream.RELEASE_TAG_RE.fullmatch(expected_release_tag))

        def run_main(input_tag: str) -> dict[str, str]:
            manifest_tags_seen: list[str] = []

            def fake_manifest_rev(tag, allow_404=False):
                manifest_tags_seen.append(tag)
                return laguna_rev if tag == "2026122600" else None

            def fake_deref(repo, tag, allow_404=False):
                return kp_sha if tag == "2026122600-muzel" else None

            with tempfile.TemporaryDirectory() as tmp:
                out_file = Path(tmp, "gh_out.txt")
                env = {
                    "INPUT_KERNEL_TAG": input_tag,
                    "INPUT_KERNEL_SHA": "",
                    "INPUT_KSU_SHA": resolve_upstream.DEFAULT_KSU_SHA,
                    "INPUT_KSU_VERSION": resolve_upstream.DEFAULT_KSU_VERSION,
                    "INPUT_FORCE_BUILD": "false",
                    "GITHUB_REPOSITORY": "o/r",
                    "SCRIPTS_DIR": str(REPO_ROOT / "scripts"),
                    "GITHUB_OUTPUT": str(out_file),
                }
                with (
                    mock.patch.dict(os.environ, env, clear=False),
                    mock.patch.object(resolve_upstream, "fetch_frankel_stable", return_value="2026122600"),
                    mock.patch.object(resolve_upstream, "fetch_manifest_laguna_rev", side_effect=fake_manifest_rev),
                    mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref),
                    mock.patch.object(resolve_upstream, "release_exists", return_value=False),
                    mock.patch.object(resolve_upstream, "fetch_latest_ksu_release", return_value="v3.3.2"),
                ):
                    rc = resolve_upstream.main()
                    self.assertEqual(rc, 0)
                parsed = dict(
                    line.split("=", 1)
                    for line in out_file.read_text(encoding="utf-8").splitlines()
                    if "=" in line
                )
                parsed["_manifest_tags_seen"] = ",".join(manifest_tags_seen)
                return parsed

        # 1. Auto mode
        out_auto = run_main("")
        self.assertEqual(out_auto["frankel_stable"], "2026122600")
        self.assertEqual(out_auto["kernel_pixel_tag"], "2026122600-muzel")
        self.assertEqual(out_auto["kernel_pixel_sha"], kp_sha)
        self.assertEqual(out_auto["prebuilt_kernel_rev"], laguna_rev)
        self.assertEqual(out_auto["release_tag"], expected_release_tag)
        self.assertEqual(out_auto["kernel_source_mode"], "exact")
        self.assertEqual(out_auto["_manifest_tags_seen"], "2026122600")

        # 2. Manual mode with explicit `-muzel` tag: must strip `-muzel` for frankel_stable & platform_manifest
        out_man_muzel = run_main("2026122600-muzel")
        self.assertEqual(out_man_muzel["frankel_stable"], "2026122600")
        self.assertEqual(out_man_muzel["kernel_pixel_tag"], "2026122600-muzel")
        self.assertEqual(out_man_muzel["kernel_pixel_sha"], kp_sha)
        self.assertEqual(out_man_muzel["prebuilt_kernel_rev"], laguna_rev)
        self.assertEqual(out_man_muzel["release_tag"], expected_release_tag)
        self.assertEqual(out_man_muzel["kernel_source_mode"], "manual")
        self.assertEqual(out_man_muzel["_manifest_tags_seen"], "2026122600")

        # 3. Manual mode with bare 10-digit tag resolves to `2026122600-muzel` seamlessly
        out_man_bare = run_main("2026122600")
        self.assertEqual(out_man_bare["frankel_stable"], "2026122600")
        self.assertEqual(out_man_bare["kernel_pixel_tag"], "2026122600-muzel")
        self.assertEqual(out_man_bare["prebuilt_kernel_rev"], laguna_rev)
        self.assertEqual(out_man_bare["release_tag"], expected_release_tag)
        self.assertEqual(out_man_bare["kernel_source_mode"], "manual")

        # 4. Manual mode rejects `-spacecraft` fail-closed
        with self.assertRaises(SystemExit) as ctx:
            run_main("2026122600-spacecraft")
        self.assertIn("Invalid kernel_pixel_tag", str(ctx.exception))

    def test_userland_only_walkback_matches_prior_muzel_suffixed_tag(self):
        rev_qpr2 = "e" * 40
        kp_sha_qpr2 = "f" * 40

        def fake_deref(repo, tag, allow_404=False):
            return kp_sha_qpr2 if tag == "2026122600-muzel" else None

        def fake_manifest_rev(tag, allow_404=False):
            return {"2026122600": rev_qpr2}.get(tag)

        with (
            mock.patch.object(resolve_upstream, "deref_tag_sha", side_effect=fake_deref),
            mock.patch.object(resolve_upstream, "list_prior_manifest_tags", return_value=["2026122600"]),
            mock.patch.object(resolve_upstream, "fetch_manifest_laguna_rev", side_effect=fake_manifest_rev),
        ):
            ktag, ksha, mode = resolve_upstream.resolve_kernel_via_manifest("2026122800", rev_qpr2)
        self.assertEqual(ktag, "2026122600-muzel")
        self.assertEqual(ksha, kp_sha_qpr2)
        self.assertEqual(mode, "manifest-matched")

    def test_find_reusable_release_matches_muzel_suffixed_tag_and_rejects_spacecraft(self):
        import json

        rev = "a" * 40
        kp_sha = "b" * 40
        ksu_sha = resolve_upstream.DEFAULT_KSU_SHA
        tag = "muzel-2026122600-ksu-32767-12345678"
        assets_11 = [{"name": n, "state": "uploaded", "size": 1024} for n in sorted(resolve_upstream.REQUIRED_RELEASE_ASSETS)]

        good_body = (
            f"prebuilt_kernel_rev={rev}\nkernel_pixel_tag=2026122600-muzel\n"
            f"kernel_pixel_sha={kp_sha}\nksu_sha={ksu_sha}\nksu_version=32767\n"
        )
        good_rel = [{"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": good_body}]
        with mock.patch.object(resolve_upstream, "http_get", return_value=(200, json.dumps(good_rel))):
            found = resolve_upstream.find_reusable_release("o/r", rev, ksu_sha, "32767", "12345678")
        self.assertIsNotNone(found)
        self.assertEqual(found["release_tag"], tag)
        self.assertEqual(found["kernel_pixel_tag"], "2026122600-muzel")
        self.assertEqual(found["kernel_pixel_sha"], kp_sha)

        # Must reject `-spacecraft` and mismatched version `-muzel` tags
        for bad_kp_tag in ("2026122600-spacecraft", "2026121600-muzel", "2026122600-muzel-extra"):
            bad_body = good_body.replace("2026122600-muzel", bad_kp_tag)
            bad_rel = [{"draft": False, "prerelease": False, "tag_name": tag, "assets": assets_11, "body": bad_body}]
            with mock.patch.object(resolve_upstream, "http_get", return_value=(200, json.dumps(bad_rel))):
                self.assertIsNone(
                    resolve_upstream.find_reusable_release("o/r", rev, ksu_sha, "32767", "12345678"),
                    f"Expected None for kernel_pixel_tag={bad_kp_tag!r}",
                )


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

    def test_remote_branch_probe_retries_on_timeout_and_falls_back_to_direct_sha(self):
        calls = []

        def fake_run_bounded(cmd, *, timeout, cwd=None, capture_output=False):
            calls.append(timeout)
            if len(calls) == 1:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef\trefs/heads/17-qpr2-muzel\n", stderr="")

        with (
            mock.patch.object(sync_manifest, "run_bounded", side_effect=fake_run_bounded),
            mock.patch.object(sync_manifest.time, "sleep"),
        ):
            self.assertEqual(
                sync_manifest.probe_remote_branch(
                    "https://github.com/GrapheneOS/kernel_common-6.18", "refs/heads/17-qpr2-muzel"
                ),
                "exists",
            )
        self.assertEqual(len(calls), 2)

        # If all 3 attempts time out -> "unknown", and partition_manifest falls back to direct 40-char SHA fetch
        def always_timeout(cmd, *, timeout, cwd=None, capture_output=False):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

        with (
            mock.patch.object(sync_manifest, "run_bounded", side_effect=always_timeout),
            mock.patch.object(sync_manifest.time, "sleep"),
        ):
            self.assertEqual(
                sync_manifest.probe_remote_branch(
                    "https://github.com/GrapheneOS/kernel_common-6.18", "refs/heads/17-qpr2-muzel"
                ),
                "unknown",
            )
            sanitized, direct = sync_manifest.partition_manifest(SAMPLE_AOSP_MANIFEST)
            self.assertEqual({d["path"] for d in direct}, {"build/kernel", "common"})
            self.assertNotIn("kernel_common-6.18", sanitized)

    def test_expected_manifest_revisions_extracted_for_hard_head_assert(self):
        revs = sync_manifest.extract_expected_revisions(SAMPLE_AOSP_MANIFEST)
        self.assertEqual(revs["build/kernel"], "5720ea70c1823c44acb7703edc68be3946312880")
        self.assertEqual(revs["common"], "58c6344cf6c2103321b60b3bc50c5e5a6db7e6e5")

    def test_repair_incomplete_worktrees_restores_files_left_missing_by_killed_sync(self):
        # Root cause of CNB #50787540211 (sn=cnb-nih-1kac4nq9t): attempt 1 of
        # `repo sync` hit the 900s timeout and was SIGKILLed mid-checkout. Repo
        # had already created `.git` and set HEAD to the pinned revision, so
        # attempt 2 skipped read-tree/checkout and reported success while the
        # worktree was incomplete (e.g. prebuilts/clang/host/linux-x86/kleaf
        # missing -> Bazel "is not a package" at minute 33).
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            proj = ws / "prebuilts" / "clang" / "host" / "linux-x86"
            (proj / "kleaf").mkdir(parents=True)
            (proj / "kleaf" / "BUILD.bazel").write_text("exports_files([])\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(proj)], check=True)
            subprocess.run(["git", "-C", str(proj), "config", "user.email", "builder@localhost"], check=True)
            subprocess.run(["git", "-C", str(proj), "config", "user.name", "Builder"], check=True)
            subprocess.run(["git", "-C", str(proj), "add", "."], check=True)
            # CNB sets global commit.gpgsign=true with an author-identity-checking
            # signer; disable signing for this local fixture repo.
            subprocess.run(
                ["git", "-C", str(proj), "-c", "commit.gpgsign=false", "commit", "-qm", "init"],
                check=True,
            )
            rev = subprocess.check_output(
                ["git", "-C", str(proj), "rev-parse", "HEAD"], text=True
            ).strip()

            (proj / "kleaf" / "BUILD.bazel").unlink()
            repaired = sync_manifest.repair_incomplete_worktrees(
                ws, {"prebuilts/clang/host/linux-x86": rev}
            )
            self.assertEqual(repaired, ["prebuilts/clang/host/linux-x86"])
            self.assertTrue((proj / "kleaf" / "BUILD.bazel").is_file())

    def test_repo_sync_timeout_is_long_enough_for_partial_clone_prebuilts(self):
        self.assertGreaterEqual(sync_manifest.REPO_SYNC_TIMEOUT_SEC, 1800)

    def test_run_bounded_does_not_inject_aggressive_git_low_speed_abort(self):
        # Regression: 60f4a1b added GIT_HTTP_LOW_SPEED_LIMIT=1000 / TIME=30,
        # which aborted partial-clone prebuilt fetches with curl 28 on slow links.
        with mock.patch.dict(os.environ, {}, clear=True):
            res = sync_manifest.run_bounded(
                [
                    "/bin/sh",
                    "-c",
                    'printf "%s|%s|%s|%s" "${GIT_HTTP_LOW_SPEED_LIMIT-unset}" '
                    '"${GIT_HTTP_LOW_SPEED_TIME-unset}" "$GIT_TERMINAL_PROMPT" "$GIT_ASKPASS"',
                ],
                timeout=10,
                capture_output=True,
            )
        self.assertEqual(res.returncode, 0, res.stderr)
        limit, slow_time, terminal_prompt, askpass = res.stdout.split("|")
        self.assertIn(limit, ("unset", "0"))
        self.assertIn(slow_time, ("unset", "0"))
        # Non-interactive credential safeguards must remain in place.
        self.assertEqual(terminal_prompt, "0")
        self.assertEqual(askpass, "/bin/false")

    def test_run_bounded_emits_periodic_heartbeat_for_quiet_commands(self):
        import contextlib
        import io
        import time as _time

        buf = io.StringIO()
        t0 = _time.monotonic()
        with contextlib.redirect_stdout(buf):
            res = sync_manifest.run_bounded(
                ["sh", "-c", "sleep 0.7; echo done"],
                timeout=10,
                capture_output=True,
                heartbeat_interval=0.15,
            )
        elapsed = _time.monotonic() - t0
        self.assertEqual(res.returncode, 0, res.stderr)
        out = buf.getvalue()
        self.assertGreaterEqual(
            out.count("[heartbeat]"),
            2,
            f"expected periodic heartbeat lines for quiet command, got: {out!r}",
        )
        self.assertLess(elapsed, 5.0)

    def test_run_bounded_kills_grandchild_holding_stdout_without_hanging(self):
        import time as _time

        t0 = _time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            sync_manifest.run_bounded(
                ["sh", "-c", "sleep 30 & exit 0"],
                timeout=1,
                capture_output=True,
            )
        elapsed = _time.monotonic() - t0
        self.assertLess(elapsed, 8.0, f"run_bounded hung for {elapsed:.2f}s waiting on grandchild pipe")

    def test_direct_sha_fetch_does_not_retry_permanent_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            spec = {
                "path": "common",
                "name": "GrapheneOS/kernel_common-6.18",
                "url": "https://github.com/GrapheneOS/kernel_common-6.18",
                "revision": "a" * 40,
                "missing_upstream": "17-muzel",
                "probe_reason": "absent",
                "linkfiles": [],
                "copyfiles": [],
            }

            def fake_run(cmd, *, timeout, cwd=None, capture_output=False):
                if "rev-parse" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=("f" * 40) + "\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch.object(sync_manifest, "run_bounded", side_effect=fake_run),
                mock.patch.object(sync_manifest.time, "sleep") as sleep_mock,
            ):
                with self.assertRaises(sync_manifest.PermanentSyncError):
                    sync_manifest.fetch_direct_sha_project(ws, spec)
                sleep_mock.assert_not_called()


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

    def test_allows_2026121600_upstream_common_rebase_only_when_cryptographic_anchors_match(self):
        # Simulates GrapheneOS 2026121600: official laguna prebuilt has gbe612a641401 while
        # kernel_pixel@2026121600 manifest common was rebased to gdd9e9d4ad39b (same 6.18.67-android17-6-*-muzel-4k).
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                orig_banner=b"Linux version 6.18.67-android17-6-gbe612a641401-muzel-4k (build)\x00",
                ci_banner=b"Linux version 6.18.67-android17-6-gdd9e9d4ad39b-dirty-muzel-4k (build)\x00",
                official_img_sha="AUTO",
                ci_stable="2026121600",
            )
            res = verify_phase2_parity.verify_parity(
                orig_kernel=orig_k,
                orig_dtbo=orig_dtbo,
                orig_dtb=orig_dtb,
                ci_dir=ci_dir,
                ota_ver="2026121600",
                allow_userland_reuse=False,
                decompress_fn=_raw_reader,
            )
            self.assertTrue(res["official_image_verified"])
            self.assertTrue(res["common_commit_rebased"])
            self.assertTrue(res["ci_dirty"])

        # Must FAIL CLOSED if -dirty is misplaced or multiple -g<hex> tokens appear
        for bad_ci in (
            b"Linux version 6.18.67-android17-6-dirty-gdd9e9d4ad39b-muzel-4k (build)\x00",
            b"Linux version 6.18.67-android17-6-g1111111-gdd9e9d4ad39b-muzel-4k (build)\x00",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                    Path(tmp),
                    orig_banner=b"Linux version 6.18.67-android17-6-gbe612a641401-muzel-4k (build)\x00",
                    ci_banner=bad_ci,
                    official_img_sha="AUTO",
                    ci_stable="2026121600",
                )
                with self.assertRaises(RuntimeError) as ctx:
                    verify_phase2_parity.verify_parity(
                        orig_kernel=orig_k,
                        orig_dtbo=orig_dtbo,
                        orig_dtb=orig_dtb,
                        ci_dir=ci_dir,
                        ota_ver="2026121600",
                        allow_userland_reuse=False,
                        decompress_fn=_raw_reader,
                    )
                self.assertIn("Kernel release mismatch", str(ctx.exception))

        # Must FAIL CLOSED if official_image_lz4_sha256 is missing
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                orig_banner=b"Linux version 6.18.67-android17-6-gbe612a641401-muzel-4k (build)\x00",
                ci_banner=b"Linux version 6.18.67-android17-6-gdd9e9d4ad39b-dirty-muzel-4k (build)\x00",
                official_img_sha=None,
                ci_stable="2026121600",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026121600",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("Kernel release mismatch", str(ctx.exception))

        # Must FAIL CLOSED if Linux patchlevel differs (6.18.66 vs 6.18.67) even with matching anchors
        with tempfile.TemporaryDirectory() as tmp:
            orig_k, orig_dtbo, orig_dtb, ci_dir = self._build_fixture(
                Path(tmp),
                orig_banner=b"Linux version 6.18.67-android17-6-gbe612a641401-muzel-4k (build)\x00",
                ci_banner=b"Linux version 6.18.66-android17-6-gdd9e9d4ad39b-dirty-muzel-4k (build)\x00",
                official_img_sha="AUTO",
                ci_stable="2026121600",
            )
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.verify_parity(
                    orig_kernel=orig_k,
                    orig_dtbo=orig_dtbo,
                    orig_dtb=orig_dtb,
                    ci_dir=ci_dir,
                    ota_ver="2026121600",
                    allow_userland_reuse=False,
                    decompress_fn=_raw_reader,
                )
            self.assertIn("Kernel release mismatch", str(ctx.exception))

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
        self.assertEqual(len(verify_phase2_parity.ARB_FIRMWARE_23_PARTITIONS), 23)
        base_parts = {
            **{fw: (1_048_576, f"{i:02x}" * 32, 0) for i, fw in enumerate(sorted(verify_phase2_parity.ARB_FIRMWARE_23_PARTITIONS))},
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

        # Super dynamic partition + COW overflow must fail closed (both groups identical, overflow by partition size)
        overflow_orig = {
            **orig_m,
            "groups": {"google_dynamic_partitions": (1_000_000_000, ["system", "system_dlkm", "vendor_dlkm"])},
        }
        overflow_super = {
            **resc_m,
            "groups": overflow_orig["groups"],
        }
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(overflow_orig, overflow_super, label="root", is_root=True)
        self.assertIn("google_dynamic_partitions", str(ctx.exception))

        # Reordered dynamic group members with identical size & member set must pass (order-insensitive)
        reordered_groups = {
            **resc_m,
            "groups": {"google_dynamic_partitions": (8_527_020_032, ["vendor_dlkm", "system", "system_dlkm"])},
        }
        res_reordered = verify_phase2_parity.audit_payload_manifest_pair(
            orig_m, reordered_groups, label="root", is_root=True
        )
        self.assertIn("google_dynamic_partitions", res_reordered["group_margins"])

        # Forged/modified dynamic group definition in signed OTA must fail closed
        forged_groups = {
            **resc_m,
            "groups": {"google_dynamic_partitions": (99_000_000_000, ["system", "system_dlkm", "vendor_dlkm"])},
        }
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, forged_groups, label="root", is_root=True)
        self.assertIn("group", str(ctx.exception).lower())

        # Injected delta old_partition_info on full OTA must fail closed
        injected_delta = {**resc_m, "old_info_partitions": {"abl"}}
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, injected_delta, label="root", is_root=True)
        self.assertIn("old_partition_info", str(ctx.exception))

        # Zero InstallOperations on non-zero partition must fail closed
        zero_ops = {**resc_m, "op_counts": {k: (0 if k == "abl" else 1) for k in base_parts}}
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, zero_ops, label="root", is_root=True)
        self.assertIn("abl", str(ctx.exception))


class TestRepoShellAntiBrickGuards(unittest.TestCase):
    def test_zero_find_pipe_grep_q_across_scripts_and_workflows(self):
        import re

        rx = re.compile(r"\bfind\b[^\n|]*\|\s*grep\s+[^\n]*-[a-zA-Z]*q")
        hits = []
        for pattern in ("scripts/*.sh", ".github/scripts/*.sh", ".github/workflows/*.yml", ".github/workflows/*.yaml", ".cnb.yml"):
            for fp in sorted(REPO_ROOT.glob(pattern)):
                for lineno, line in enumerate(fp.read_text(encoding="utf-8").splitlines(), 1):
                    if line.lstrip().startswith("#"):
                        continue
                    if rx.search(line):
                        hits.append(f"{fp.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
        self.assertEqual(hits, [], f"SIGPIPE-prone `find | grep -q` found: {hits}")

    def test_cnb_yml_gate1_and_build_hygiene_invariants(self):
        import re

        cnb_text = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8")
        # Gate 1: Only api_trigger_* / web_trigger_* event keys allowed under "**"
        # Check shutil.which("ruby") so Ubuntu 24.04 containers without ruby cleanly fall back to strict regex
        ruby_bin = shutil.which("ruby")
        if ruby_bin:
            ruby_res = subprocess.run(
                [
                    ruby_bin,
                    "-ryaml",
                    "-e",
                    'doc = YAML.load_file(ARGV[0]); abort("unexpected top-level keys") unless doc.is_a?(Hash) && doc.keys == ["**"] && doc["**"].is_a?(Hash); puts doc["**"].keys.join("\n")',
                    str(REPO_ROOT / ".cnb.yml"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ruby_res.returncode, 0, ruby_res.stderr)
            event_keys = [k.strip() for k in ruby_res.stdout.splitlines() if k.strip()]
        else:
            top_keys = re.findall(r'^([^\s#][^:\n]*):\s*(?:#.*)?$', cnb_text, re.M)
            self.assertEqual([k.strip().strip("\"'") for k in top_keys], ["**"])
            event_keys = re.findall(r'^  [\'"]?([A-Za-z0-9_.-]+)[\'"]?:\s*(?:#.*)?$', cnb_text, re.M)
        self.assertGreater(len(event_keys), 0)
        for ev in event_keys:
            self.assertTrue(
                ev.startswith(("api_trigger_", "web_trigger_")),
                f"Forbidden CNB Gate 1 trigger key in .cnb.yml: {ev}",
            )
        # Zero Huawei ecosystem mirrors
        self.assertNotRegex(cnb_text.lower(), r"huaweicloud|myhuaweicloud|huawei\.com")
        # Must export GITHUB_REPOSITORY for resolve_upstream.py dedup and shutdown Bazel + cleanup /tmp/build
        self.assertEqual(cnb_text.count('GITHUB_REPOSITORY: "Jay-Void-BA/pixel10-gos-2b-kernel"'), 3)
        self.assertGreaterEqual(cnb_text.count('tools/bazel" shutdown || true'), 3)
        # 3 条 x86 pipeline 统一降为 16 核（devpool 原 64 核 → 16 核，与 cipool/web 对齐，避免空烧核时）。
        self.assertEqual(cnb_text.count("cpus: 64"), 0)
        self.assertEqual(cnb_text.count("cpus: 16"), 3)
        self.assertEqual(cnb_text.count("cpus: 4"), 3)
        self.assertEqual(cnb_text.count("        BAZEL_JOBS:"), 3)
        self.assertEqual(cnb_text.count("        CARGO_BUILD_JOBS:"), 3)
        self.assertEqual(cnb_text.count("'--local_ram_resources=HOST_RAM*.65'"), 3)
        self.assertGreaterEqual(cnb_text.count("signing_key.pem"), 3)
        self.assertGreaterEqual(cnb_text.count("trap cleanup_build_env EXIT"), 3)
        self.assertEqual(cnb_text.count("trap '' TERM INT"), 3)
        self.assertEqual(cnb_text.count("trap 'exit 143' TERM"), 3)
        self.assertEqual(cnb_text.count("trap 'exit 130' INT"), 3)
        self.assertEqual(cnb_text.count('case "$TMP_AVAIL_KB" in'), 3)
        self.assertNotIn("x86_64 64 核", cnb_text)
        self.assertGreaterEqual(cnb_text.count("rm -rf /tmp/build"), 6)

    def test_cnb_yml_stage_scripts_are_in_sync_and_input_defaults_are_present(self):
        import re

        cnb_lines = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8").splitlines()

        def extract(stage_name):
            scripts = []
            for index, line in enumerate(cnb_lines):
                if line.strip() != f"- name: {stage_name}":
                    continue
                j = index + 1
                while j < len(cnb_lines) and not re.match(r"^\s+script: \|\s*$", cnb_lines[j]):
                    j += 1
                if j >= len(cnb_lines):
                    continue
                indent = len(cnb_lines[j]) - len(cnb_lines[j].lstrip()) + 2
                body = []
                k = j + 1
                while k < len(cnb_lines):
                    cur = cnb_lines[k]
                    if cur.strip() and (len(cur) - len(cur.lstrip())) < indent:
                        break
                    body.append(cur[indent:] if cur.strip() else "")
                    k += 1
                scripts.append("\n".join(body))
            return scripts

        build_scripts = extract("stage-build-and-verify")
        hygiene_scripts = extract("stage-workspace-hygiene")
        self.assertEqual(len(build_scripts), 6, "expected 6 stage-build-and-verify scripts")
        self.assertEqual(len(hygiene_scripts), 6, "expected 6 stage-workspace-hygiene scripts")
        x86_scripts = [s for s in build_scripts if "build_muzel.sh" in s]
        lint_scripts = [s for s in build_scripts if "build_muzel.sh" not in s]
        self.assertEqual(len(x86_scripts), 3)
        self.assertEqual(len(lint_scripts), 3)
        self.assertEqual(len(set(x86_scripts)), 1, "3 x86 stage scripts drifted")
        self.assertEqual(len(set(lint_scripts)), 1, "3 lint stage scripts drifted")
        self.assertEqual(len(set(hygiene_scripts)), 1, "6 hygiene stage scripts drifted")
        cnb_text = "\n".join(cnb_lines)
        # 每个 pipeline 精确 2 个业务 stage（cnb-first-dispatch.yml 的 expected_stages=2 契约）。
        self.assertEqual(len(re.findall(r"(?m)^        - name: stage-", cnb_text)), 12)
        self.assertEqual(
            set(re.findall(r"(?m)^  (?:api|web)_trigger_[a-z0-9_]+:", cnb_text)),
            {
                "  api_trigger_build_devpool:",
                "  api_trigger_build_cipool:",
                "  api_trigger_build_devpool_kernel_x86:",
                "  api_trigger_build_cipool_kernel_x86:",
                "  web_trigger_build:",
                "  web_trigger_build_kernel_x86:",
            },
        )
        # 超时与心跳轮次锁定：x86 build 90m（+ hygiene 10m = 100m 轮询窗口），toolchain-cache 25m，lint 15m，hygiene 10m。
        self.assertEqual(cnb_text.count("          timeout: 90m"), 3)
        self.assertEqual(cnb_text.count("          timeout: 25m"), 3)
        self.assertEqual(cnb_text.count("          timeout: 15m"), 3)
        self.assertEqual(cnb_text.count("          timeout: 10m"), 6)
        self.assertEqual(cnb_text.count('-lt 95 ]; do sleep 60;'), 3)
        self.assertEqual(cnb_text.count('        BAZEL_JOBS: "12"'), 3)
        self.assertEqual(cnb_text.count('        CARGO_BUILD_JOBS: "6"'), 3)
        self.assertEqual(cnb_text.count('        ZSTD_NBTHREADS: "6"'), 3)
        self.assertEqual(cnb_text.count("        cpus: 16"), 3)
        for key in (
            "INPUT_KERNEL_TAG",
            "INPUT_KERNEL_SHA",
            "INPUT_KSU_SHA",
            "INPUT_KSU_VERSION",
            "INPUT_FORCE_BUILD",
        ):
            self.assertNotRegex(cnb_text, rf'(?m)^\s+"?{key}"?\s*:', f"static pipeline env {key} must not override trigger params")
            for script in x86_scripts:
                self.assertIn(f"{key}:-", script, f"missing ${{{key}:-default}} fallback in x86 stage")

    def test_cnb_x86_stage_installs_git_before_git_config(self):
        import re

        cnb_lines = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8").splitlines()
        scripts = []
        for index, line in enumerate(cnb_lines):
            if line.strip() != "- name: stage-build-and-verify":
                continue
            j = index + 1
            while j < len(cnb_lines) and not re.match(r"^\s+script: \|\s*$", cnb_lines[j]):
                j += 1
            if j >= len(cnb_lines):
                continue
            indent = len(cnb_lines[j]) - len(cnb_lines[j].lstrip()) + 2
            body = []
            k = j + 1
            while k < len(cnb_lines):
                cur = cnb_lines[k]
                if cur.strip() and (len(cur) - len(cur.lstrip())) < indent:
                    break
                body.append(cur[indent:] if cur.strip() else "")
                k += 1
            script = "\n".join(body)
            if "build_muzel.sh" in script:
                scripts.append(script)
        self.assertEqual(len(scripts), 3, "expected 3 x86 kernel stage scripts")
        for script in scripts:
            install_pos = script.find("apt-get install")
            self.assertNotEqual(install_pos, -1)
            pre_install = script[:install_pos]
            # Base ubuntu:24.04 has no git; any git invocation before apt-get
            # install aborts the stage under `set -eu` with exit 127.
            for lineno, line in enumerate(pre_install.splitlines(), 1):
                self.assertNotRegex(
                    line.strip(),
                    r"^git\s+",
                    f"git invoked before apt-get install at pre-install line {lineno}: {line}",
                )
            for marker in (
                "git config --global user.name",
                "git config --global user.email",
                "git config --global color.ui",
            ):
                pos = script.find(marker)
                self.assertNotEqual(pos, -1, f"missing {marker}")
                self.assertGreater(pos, install_pos, f"{marker} must run after apt-get install git")

    def test_cnb_x86_stage_installs_host_c_toolchain(self):
        import re

        cnb_lines = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8").splitlines()
        scripts = []
        for index, line in enumerate(cnb_lines):
            if line.strip() != "- name: stage-build-and-verify":
                continue
            j = index + 1
            while j < len(cnb_lines) and not re.match(r"^\s+script: \|\s*$", cnb_lines[j]):
                j += 1
            if j >= len(cnb_lines):
                continue
            indent = len(cnb_lines[j]) - len(cnb_lines[j].lstrip()) + 2
            body = []
            k = j + 1
            while k < len(cnb_lines):
                cur = cnb_lines[k]
                if cur.strip() and (len(cur) - len(cur.lstrip())) < indent:
                    break
                body.append(cur[indent:] if cur.strip() else "")
                k += 1
            script = "\n".join(body)
            if "build_muzel.sh" in script:
                scripts.append(script)
        self.assertEqual(len(scripts), 3, "expected 3 x86 kernel stage scripts")
        for script in scripts:
            install_pos = script.find("apt-get install")
            self.assertNotEqual(install_pos, -1)
            install_block = script[install_pos:script.find("\n\n", install_pos)]
            # ubuntu:24.04 base image has no host C compiler/linker; rustup minimal
            # toolchain also ships no `cc`, so KernelSU build scripts and Kleaf fail
            # with "linker `cc` not found" (CNB #cnb-7kr-1kac1oq1n root cause).
            self.assertRegex(
                install_block,
                r"\bbuild-essential\b",
                "x86 kernel stage must install build-essential (host cc/gcc/make/libc6-dev)",
            )

    def test_cnb_x86_stage_emits_heartbeat_and_cleans_it_up(self):
        import re

        cnb_lines = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8").splitlines()
        scripts = []
        for index, line in enumerate(cnb_lines):
            if line.strip() != "- name: stage-build-and-verify":
                continue
            j = index + 1
            while j < len(cnb_lines) and not re.match(r"^\s+script: \|\s*$", cnb_lines[j]):
                j += 1
            if j >= len(cnb_lines):
                continue
            indent = len(cnb_lines[j]) - len(cnb_lines[j].lstrip()) + 2
            body = []
            k = j + 1
            while k < len(cnb_lines):
                cur = cnb_lines[k]
                if cur.strip() and (len(cur) - len(cur.lstrip())) < indent:
                    break
                body.append(cur[indent:] if cur.strip() else "")
                k += 1
            script = "\n".join(body)
            if "build_muzel.sh" in script:
                scripts.append(script)
        self.assertEqual(len(scripts), 3, "expected 3 x86 kernel stage scripts")
        for script in scripts:
            # CNB force-closes a stage after 10m with zero stdout; a periodic
            # heartbeat keeps long quiet phases (repo sync, Kleaf) alive.
            self.assertIn("HEARTBEAT_PID", script)
            self.assertRegex(script, r"sleep 60")
            self.assertRegex(script, r"\[heartbeat\]")
            # cleanup_build_env must kill the heartbeat subshell so it cannot leak
            cleanup = script[script.find("cleanup_build_env() {"):script.find("trap cleanup_build_env EXIT")]
            self.assertIn("HEARTBEAT_PID", cleanup)
            self.assertIn("kill", cleanup)

    def test_workflows_and_cnb_dispatch_hardening_guards(self):
        build_wf = (REPO_ROOT / ".github" / "workflows" / "build-muzel-ksu.yml").read_text(encoding="utf-8")
        self.assertIn('tools/bazel" shutdown || true', build_wf)
        self.assertIn("publish-release-${{ needs.check-update.outputs.release_tag }}", build_wf)
        self.assertIn("if: always()", build_wf)
        self.assertIn("signing_key.pem", build_wf)

        dispatch_wf = (REPO_ROOT / ".github" / "workflows" / "cnb-first-dispatch.yml").read_text(encoding="utf-8")
        self.assertIn('tools/bazel" shutdown || true', dispatch_wf)
        self.assertIn("steps.cnb_sync.outputs.sync_ok == 'true'", dispatch_wf)
        self.assertIn("*assword*)", dispatch_wf)
        self.assertIn("if: always()", dispatch_wf)
        self.assertIn("signing_key.pem", dispatch_wf)
        # 16C x (90m build + 10m hygiene + 10m keepAlive) = 16x6600 = 105600 core-sec -> dev reserve 105600;
        # 16C x (90m build + 10m hygiene) = 16x6000 = 96000 core-sec -> CI reserve 96000 (within 6000s poll window).
        self.assertIn("'105600'", dispatch_wf)
        self.assertIn("CNB_CI_RESERVE_SEC:", dispatch_wf)
        self.assertIn("'96000'", dispatch_wf)
        self.assertIn("'6000'", dispatch_wf)

        dispatch_sh = (REPO_ROOT / ".github" / "scripts" / "cnb-dispatch.sh").read_text(encoding="utf-8")
        self.assertIn('BUSINESS_SUCCESS" -ne "$BUSINESS_TOTAL"', dispatch_sh)
        self.assertIn('BUSINESS_TOTAL" -lt "$CNB_EXPECTED_STAGES"', dispatch_sh)
        self.assertIn("0[0-9]*", dispatch_sh)
        self.assertIn("WORKSPACE_CLEANUP_ATTEMPTED", dispatch_sh)
        self.assertIn("trap '' INT TERM", dispatch_sh)
        self.assertIn('rm -rf "$WORK_DIR" || true', dispatch_sh)
        self.assertNotIn('stop_workspace "$STARTED_SN"\n', dispatch_sh)

        # Leading-zero octal input (09) must fail cleanly at validation, not crash bash arithmetic
        env = os.environ.copy()
        env["CNB_POLL_INTERVAL_SEC"] = "09"
        env["CNB_TRIGGER_ENABLED"] = "false"
        res = subprocess.run(
            ["bash", str(REPO_ROOT / ".github" / "scripts" / "cnb-dispatch.sh")],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("value too great for base", res.stderr + res.stdout)

    def test_build_ksuinit_enforces_supported_ndk_on_fallback_and_source_properties(self):
        script_path = REPO_ROOT / "scripts" / "build_ksuinit.sh"
        txt = script_path.read_text(encoding="utf-8")
        # Final NDK gate (after NDK_FALLBACK_URL extraction) must validate is_supported_ndk_dir
        self.assertIn('! is_supported_ndk_dir "${NDK_HOME}"', txt)
        # Extract and runtime-test is_supported_ndk_dir() directly in bash
        import re

        m = re.search(r"is_supported_ndk_dir\(\)\s*\{.*?\n\}", txt, re.S)
        self.assertIsNotNone(m, "is_supported_ndk_dir() function not found")
        fn_src = m.group(0)
        with tempfile.TemporaryDirectory() as tmp:
            d_r27 = Path(tmp, "android-ndk-r27c")
            d_r27.mkdir()
            (d_r27 / "source.properties").write_text("Pkg.Desc = Android NDK\nPkg.Revision = 27.2.12479018\n", encoding="utf-8")
            d_r30 = Path(tmp, "android-ndk-r30")
            d_r30.mkdir()
            (d_r30 / "source.properties").write_text("Pkg.Desc = Android NDK\nPkg.Revision = 30.0.123456\n", encoding="utf-8")
            d_spoof = Path(tmp, "29.0.1")
            d_spoof.mkdir()
            (d_spoof / "source.properties").write_text("Pkg.Desc = Android NDK\nPkg.Revision = 30.1.0\n", encoding="utf-8")
            d_r28_no_props = Path(tmp, "android-ndk-r28b")
            d_r28_no_props.mkdir()
            for d_path, want_ok in ((d_r27, True), (d_r28_no_props, True), (d_r30, False), (d_spoof, False)):
                res = subprocess.run(
                    ["bash", "-c", f'{fn_src}\nis_supported_ndk_dir "$1"', "_", str(d_path)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode == 0, want_ok, f"Unexpected NDK verdict for {d_path.name}")

    def test_verify_and_package_asserts_kernelsu_version_and_clean_heredoc(self):
        txt = (REPO_ROOT / "scripts" / "verify_and_package.sh").read_text(encoding="utf-8")
        self.assertIn("welcome to KernelSU version ", txt)
        for extra_flag in (
            "CONFIG_RANDOMIZE_BASE=y",
            "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y",
            "CONFIG_STRICT_KERNEL_RWX=y",
            "CONFIG_SECCOMP_FILTER=y",
            "CONFIG_SECURITY_SELINUX=y",
            "CONFIG_SECURITY_LOCKDOWN_LSM=y",
            "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y",
        ):
            self.assertIn(extra_flag, txt)
        # All modules must verify SHA-256 OID present and SHA-1 OID absent in PKCS#7 CMS DER
        self.assertIn(r"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01", txt)
        self.assertIn(r"\x06\x05\x2b\x0e\x03\x02\x1a", txt)
        self.assertIn("ci_image_lz4_sha256=${CI_IMAGE_LZ4_SHA256}", txt)
        self.assertIn('-T"${ZSTD_NBTHREADS:-0}"', txt)
        # Ensure BUILD_INFO.txt heredoc contains no $(...) command substitutions
        import re

        m = re.search(r'cat > "\$\{OUT_DIR\}/BUILD_INFO\.txt" <<EOF\n(.*?)\nEOF', txt, re.S)
        self.assertIsNotNone(m, "BUILD_INFO.txt heredoc not found")
        self.assertNotIn("$(", m.group(1), "Command substitution inside heredoc suppresses set -e!")


class TestOfflinePatchOtaGuards(unittest.TestCase):
    def test_cli_supports_equals_flags_and_enforces_mandatory_arb_and_official_pins(self):
        script = str(REPO_ROOT / "scripts" / "offline_patch_ota.sh")
        # Must accept --min-ver=..., --current-bootloader=..., --current-baseband=..., --unsafe-skip-arb-check
        res_help = subprocess.run(
            [
                "bash", script,
                "--min-ver=2026120600",
                "--current-bootloader=deepspace-17.4-16433848",
                "--current-baseband=g5400i-260818-261007-B-16536938",
                "--unsafe-skip-arb-check",
                "--help",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_help.returncode, 0, res_help.stderr)

        # Runtime negative test 1: omitting --min-ver / --current-bootloader must fail closed at CLI gate
        with tempfile.TemporaryDirectory() as tmp:
            dummy_files = {}
            for name in ("ota.zip", "avb.key", "pkmd.bin", "ota.key", "ota.crt", "gos.crt", "gos.pkmd"):
                p = Path(tmp, name)
                p.write_bytes(b"x")
                dummy_files[name] = str(p)
            ci_dir = Path(tmp, "ci")
            ci_dir.mkdir()
            base_args = [
                "bash", script,
                "--ota-in", dummy_files["ota.zip"],
                "--ci-dir", str(ci_dir),
                "--out-dir", str(Path(tmp, "out")),
                "--avbroot", "/usr/bin/true",
                "--afsr", "/usr/bin/true",
                "--ksud", "/usr/bin/true",
                "--key-avb", dummy_files["avb.key"],
                "--pkmd-avb", dummy_files["pkmd.bin"],
                "--key-ota", dummy_files["ota.key"],
                "--cert-ota", dummy_files["ota.crt"],
                "--official-ota-cert", dummy_files["gos.crt"],
                "--official-avb-pkmd", dummy_files["gos.pkmd"],
            ]
            # Run with minimal PATH (/usr/bin:/bin, lacking lz4/zstd on minimal CI containers)
            # to prove CLI hard-brick & official-pin gates fail closed BEFORE external tool checks
            minimal_env = {"PATH": "/usr/bin:/bin"}
            res_no_arb = subprocess.run(base_args, env=minimal_env, capture_output=True, text=True)
            self.assertNotEqual(res_no_arb.returncode, 0)
            self.assertIn("HARD-BRICK GUARD", res_no_arb.stderr)

            # Runtime negative test 2: emptying --expected-official-pkmd-sha256 must fail closed
            res_empty_pkmd = subprocess.run(
                base_args + [
                    "--min-ver=2026120600",
                    "--current-bootloader=deepspace-17.4-16433848",
                    "--expected-official-pkmd-sha256=",
                ],
                env=minimal_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_empty_pkmd.returncode, 0)
            self.assertIn("--expected-official-pkmd-sha256", res_empty_pkmd.stderr)

            # Runtime negative test 3: emptying --expected-official-ota-cert-sha256 must fail closed
            res_empty_cert = subprocess.run(
                base_args + [
                    "--min-ver=2026120600",
                    "--current-bootloader=deepspace-17.4-16433848",
                    "--expected-official-ota-cert-sha256=",
                ],
                env=minimal_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_empty_cert.returncode, 0)
            self.assertIn("--expected-official-ota-cert-sha256", res_empty_cert.stderr)

        # Static contract assertions for dual trust anchors, strict SHA256SUMS, cpio modes, and firmware ARB separation
        txt = Path(script).read_text(encoding="utf-8")
        self.assertIn("EXPECTED_OFFICIAL_OTA_CERT_SHA256=", txt)
        self.assertIn("f48ad1f626b21dc9781b5c1c6f2c00b1e5b5d0aace2ba80772efdccd677de36d", txt)
        self.assertIn("--unsafe-skip-arb-check", txt)
        self.assertIn("--current-baseband", txt)
        self.assertIn('if "RANDSTRUCT_" not in ksu_vm:', txt)
        self.assertNotIn("if os.path.isfile(bi_path):", txt)
        self.assertIn("seen_sum_files != required_sum_files", txt)
        self.assertIn("BASEBAND_CHANGED", txt)
        self.assertIn("BASEBAND_UNCHECKED", txt)
        self.assertNotIn('elif [[ "${BASEBAND_UNCHECKED}" -eq 1 ]]', txt)
        self.assertIn("new_cpio.toml", txt)
        self.assertIn("file_mode", txt)
        self.assertIn("except ImportError:", txt)
        self.assertIn("posixpath.normpath", txt)
        self.assertIn("welcome to KernelSU version ", txt)
        self.assertIn("ci_image_lz4_sha256", txt)
        sop_txt = (REPO_ROOT / "docs" / "PHASE2_OFFLINE_SOP.md").read_text(encoding="utf-8")
        self.assertIn("slot-unbootable", sop_txt)
        self.assertIn("NeoZygisk", sop_txt)



class TestCnb16CoreToolchainAndPublish(unittest.TestCase):
    """Guards for 16-core unification, CNB-side toolchain cache, and CNB direct 11-artifact publishing."""

    def _x86_scripts(self):
        import re

        lines = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8").splitlines()
        scripts = []
        for index, line in enumerate(lines):
            if line.strip() != "- name: stage-build-and-verify":
                continue
            j = index + 1
            while j < len(lines) and not re.match(r"^\s+script: \|\s*$", lines[j]):
                j += 1
            if j >= len(lines):
                continue
            indent = len(lines[j]) - len(lines[j].lstrip()) + 2
            body = []
            k = j + 1
            while k < len(lines):
                cur = lines[k]
                if cur.strip() and (len(cur) - len(cur.lstrip())) < indent:
                    break
                body.append(cur[indent:] if cur.strip() else "")
                k += 1
            script = "\n".join(body)
            if "build_muzel.sh" in script:
                scripts.append(script)
        return scripts

    def test_cnb_x86_16core_toolchain_and_publish_gates(self):
        cnb_text = (REPO_ROOT / ".cnb.yml").read_text(encoding="utf-8")
        # 16-core unified across the 3 x86 pipelines.
        self.assertEqual(cnb_text.count("        cpus: 16"), 3)
        self.assertEqual(cnb_text.count("        cpus: 64"), 0)
        self.assertEqual(cnb_text.count('        BAZEL_JOBS: "12"'), 3)
        self.assertEqual(cnb_text.count('        CARGO_BUILD_JOBS: "6"'), 3)
        self.assertEqual(cnb_text.count('        ZSTD_NBTHREADS: "6"'), 3)
        self.assertEqual(cnb_text.count("          timeout: 90m"), 3)
        self.assertEqual(cnb_text.count("-lt 95 ]; do sleep 60;"), 3)
        # CNB-side toolchain cache: one docker:cache stage per x86 pipeline.
        self.assertEqual(cnb_text.count("        - name: toolchain-cache"), 3)
        self.assertEqual(cnb_text.count("          type: docker:cache"), 3)
        self.assertEqual(cnb_text.count("          image: $TOOLCHAIN_IMAGE"), 3)
        self.assertEqual(cnb_text.count("docker/Dockerfile.cnb-x86"), 10)
        # Zero Huawei mirrors / PII in the new config.
        self.assertNotRegex(cnb_text.lower(), r"huaweicloud|myhuaweicloud|huawei\.com")
        self.assertNotRegex(cnb_text, r"/Users/|/home/[A-Za-z]")

        x86 = self._x86_scripts()
        self.assertEqual(len(x86), 3)
        self.assertEqual(len(set(x86)), 1, "3 x86 stage scripts drifted")
        for script in x86:
            # Publish runs strictly AFTER sha256sum -c and the zero-private-key gate.
            self.assertIn("cnb_publish_release.py", script)
            self.assertGreater(script.find("cnb_publish_release.py"), script.find("sha256sum -c SHA256SUMS.txt"))
            self.assertGreater(script.find("cnb_publish_release.py"), script.find("-name '*.pem'"))
            # Release target_commitish must be derived from the checked-out /workspace HEAD
            # (deterministic inside CNB; the CNB Releases API rejects create without it:
            #  HTTP 400 errcode 2000001 "target_commitish is required").
            self.assertIn('RELEASE_TARGET_COMMITISH="$(git -C /workspace rev-parse HEAD)"', script)
            self.assertGreater(script.find("RELEASE_TARGET_COMMITISH"), script.find("-name '*.pem'"))
            self.assertLess(script.find("RELEASE_TARGET_COMMITISH"), script.find("cnb_publish_release.py"))
            # Toolchain moved to /opt/toolchain (image), build dir stays /tmp/build.
            self.assertIn("/opt/toolchain", script)
            self.assertGreaterEqual(script.count("/opt/toolchain"), 3)
            self.assertIn("/tmp/build", script)
            # cleanup_build_env unchanged: bazzel shutdown + shred signing_key.pem + rm /tmp/build + bazel cache.
            self.assertIn("trap cleanup_build_env EXIT", script)
            self.assertIn("tools/bazel\" shutdown || true", script)
            self.assertIn("signing_key.pem", script)
            self.assertIn("rm -rf /tmp/build /root/.cache/bazel", script)
            # apt-get install + build-essential retained inside the "命中即跳过" fallback.
            self.assertIn("command -v repo", script)
            self.assertIn("build-essential", script)
            # No SIGPIPE-prone find | grep -q.
            self.assertNotRegex(script, r"\bfind\b[^\n|]*\|\s*grep\s+[^\n]*-[a-zA-Z]*q")

    def test_cnb_dockerfile_supply_chain(self):
        df = (REPO_ROOT / "docker" / "Dockerfile.cnb-x86").read_text(encoding="utf-8")
        # Pinned versions + hash anchors for both remote toolchains.
        self.assertIn("https://dl.google.com/android/repository/android-ndk-r27c-linux.zip", df)
        self.assertIn("090e8083a715fdb1a3e402d0763c388abb03fb4e", df)
        self.assertIn("dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13", df)
        self.assertIn("sha256sum -c -", df)
        self.assertIn("sha1sum -c -", df)
        self.assertIn("Pkg\\.Revision = 27\\.2\\.12479018", df)
        self.assertIn("1.100.1", df)
        self.assertIn("27.2.12479018", df)
        self.assertIn("/opt/toolchain", df)
        # CNB `docker:cache` builds from a bare ubuntu:24.04 image with NO CA bundle
        # ("No system certificates available"). Forcing apt onto https deadlocks the
        # build (cannot fetch https before ca-certificates is installed). Regression
        # guard: apt bootstrap must stay on ubuntu's default HTTP sources (apt still
        # GPG-verifies package integrity); rustup/NDK stay https + hash-anchored.
        self.assertNotIn("s|http://|https://|g", df)
        self.assertIn("ca-certificates", df)
        # The HTTPS rustup/NDK RUN steps must come AFTER ca-certificates is installed.
        self.assertGreater(df.find("static.rust-lang.org"), df.find("ca-certificates"))
        self.assertGreater(df.find('"${NDK_URL}"'), df.find("ca-certificates"))
        # All remote downloads HTTPS; apt sources rewritten to https.
        self.assertIn("dl.google.com", df)
        self.assertIn("static.rust-lang.org", df)
        # Zero Huawei mirrors / PII / embedded private keys (comments may *name* forbidden
        # extensions, so only assert no real PEM private-key marker or key-file suffix is present).
        self.assertNotRegex(df.lower(), r"huaweicloud|myhuaweicloud|huawei\.com")
        self.assertNotRegex(df, r"/Users/|/home/[A-Za-z]")
        self.assertNotRegex(df.lower(), r"begin [a-z0-9 ]*private key")

    def test_publish_script_token_never_in_argv(self):
        txt = (REPO_ROOT / "scripts" / "cnb_publish_release.py").read_text(encoding="utf-8")
        # Token must only travel in the Authorization header sourced from the environment.
        self.assertIn("Authorization", txt)
        self.assertIn("Bearer", txt)
        self.assertIn('os.environ.get("CNB_TOKEN"', txt)
        # Must not shell out with the token in argv.
        self.assertNotIn("subprocess", txt)
        self.assertNotIn("os.system", txt)

    def test_cnb_x86_validates_frankel_stable_and_muzel_kernel_pixel_tag(self):
        import re

        x86 = self._x86_scripts()
        self.assertEqual(len(x86), 3)
        self.assertEqual(len(set(x86)), 1, "3 x86 stage scripts drifted")
        script = x86[0]

        m_fs = re.search(r'case "\$FRANKEL_STABLE" in.*?esac', script, re.S)
        m_kt = re.search(r'case "\$KERNEL_PIXEL_TAG" in.*?esac', script, re.S)
        self.assertIsNotNone(m_fs, "missing FRANKEL_STABLE validation case in .cnb.yml x86 stage")
        self.assertIsNotNone(m_kt, "missing KERNEL_PIXEL_TAG validation case in .cnb.yml x86 stage")

        for val, want_ok in (
            ("2026122600", True),
            ("2026121600", True),
            ("2026122600-muzel", False),
            ("2026122600-spacecraft", False),
            ("202612260", False),
            ("", False),
        ):
            res = subprocess.run(
                ["sh", "-c", f'FRANKEL_STABLE="$1"\n{m_fs.group(0)}', "_", val],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode == 0, want_ok, f"FRANKEL_STABLE={val!r}: {res.stderr}")

        for val, want_ok in (
            ("2026121600", True),
            ("2026122600-muzel", True),
            ("2026122600-spacecraft", False),
            ("2026122600-muzel2", False),
            ("2026122600-muzel-extra", False),
            ("202612260-muzel", False),
            ("", False),
        ):
            res = subprocess.run(
                ["sh", "-c", f'KERNEL_PIXEL_TAG="$1"\n{m_kt.group(0)}', "_", val],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode == 0, want_ok, f"KERNEL_PIXEL_TAG={val!r}: {res.stderr}")


class TestCnbPublishReleaseBehavior(unittest.TestCase):
    """Black-box tests for scripts/cnb_publish_release.py pre-upload gates (dry-run, no network)."""

    PUBLISH = REPO_ROOT / "scripts" / "cnb_publish_release.py"
    NAMES = [
        "Image.lz4", "dtb.img", "dtbo.img", "kernelsu.ko", "ksuinit-aarch64",
        "signed-modules.tar.zst", "signing_key.x509", "muzel.config",
        "KSU_SYMBOL_AUDIT.txt", "BUILD_INFO.txt",
    ]
    DEFAULT_CERT_SHA = hashlib.sha256(b"signing_key.x509-dummy").hexdigest()
    DEFAULT_IMG_SHA = hashlib.sha256(b"Image.lz4-dummy").hexdigest()
    DEFAULT_BI = (
        b"kernel_release=6.18.1-muzel-4k\nkernel_pixel_tag=2026120100\n"
        b"kernel_pixel_sha=" + b"a" * 40 + b"\nksu_version=32767\n"
        + f"signing_cert_sha256={DEFAULT_CERT_SHA}\nci_image_lz4_sha256={DEFAULT_IMG_SHA}\n".encode("ascii")
    )

    def _fixture(self, root: Path, build_info: bytes = None) -> None:
        contents = {}
        for name in self.NAMES:
            contents[name] = (build_info if (name == "BUILD_INFO.txt" and build_info is not None) else self.DEFAULT_BI) if name == "BUILD_INFO.txt" else (name + "-dummy").encode()
        for name, blob in contents.items():
            (root / name).write_bytes(blob)
        sums = [f"{hashlib.sha256(contents[n]).hexdigest()}  {n}" for n in self.NAMES]
        (root / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")

    def _run(self, directory: str, extra_env: dict = None):
        env = {"PATH": "/usr/bin:/bin", "CNB_PUBLISH_DRY_RUN": "1"}
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-B", str(self.PUBLISH), directory],
            capture_output=True, text=True, env=env,
        )

    def test_dry_run_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            res = self._run(tmp)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("DRY-RUN", res.stdout)
            expected_tag = f"cnb-phase1-2026120100-ksu32767-aaaaaaaa-{self.DEFAULT_CERT_SHA[:8]}"
            self.assertIn(expected_tag, res.stdout)

    def test_rejects_extra_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            (Path(tmp) / "evil.bin").write_bytes(b"x")
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("白名单外", res.stderr)

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            os.symlink(os.path.join(tmp, "Image.lz4"), os.path.join(tmp, "link.lz4"))
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("符号链接", res.stderr)

    def test_rejects_subdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            (Path(tmp) / "nested").mkdir()
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("子目录", res.stderr)

    def test_rejects_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            (Path(tmp) / "kernelsu.ko").write_bytes(b"")
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("为空", res.stderr)

    def test_rejects_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            (Path(tmp) / "ksuinit-aarch64").unlink()
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("缺少", res.stderr)

    def test_rejects_private_key_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            # Build the PEM marker via b"".join() so neither the source file nor the
            # Python 3.12 constant-folded .pyc triggers CI's zero-secret hygiene scanner.
            (Path(tmp) / "leak.pem").write_bytes(b"".join((b"-----BEGIN ", b"PRIVATE KEY-----\n")))
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("私钥", res.stderr)

    def test_rejects_private_key_content_sniff(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            # Overwrite a whitelisted file with PEM private-key content (sniff must catch before sha check).
            (Path(tmp) / "KSU_SYMBOL_AUDIT.txt").write_bytes(b"".join((b"-----BEGIN ", b"PRIVATE KEY-----\nAAAA\n")))
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("PEM", res.stderr)

    def test_rejects_tampered_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            (Path(tmp) / "kernelsu.ko").write_bytes(b"tampered-content")
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("不符", res.stderr)

    def test_rejects_dangerous_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_bi = (
                b"kernel_release=6.18;rm -rf\nkernel_pixel_tag=2026120100\n"
                b"kernel_pixel_sha=" + b"b" * 40 + b"\nksu_version=32767\n"
                + f"signing_cert_sha256={self.DEFAULT_CERT_SHA}\nci_image_lz4_sha256={self.DEFAULT_IMG_SHA}\n".encode("ascii")
            )
            self._fixture(Path(tmp), build_info=bad_bi)
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("kernel_release 非法", res.stderr)

    def test_derive_tag_isolates_ksu_version_and_signing_cert_no_split_brain(self):
        base = {
            "kernel_release": "6.18.67-android17-6-gdd9e9d4ad39b-dirty-muzel-4k",
            "kernel_pixel_tag": "2026121600",
            "kernel_pixel_sha": "a" * 40,
            "ksu_version": "32767",
            "signing_cert_sha256": "1" * 64,
        }
        t_base = cnb_publish_release.derive_tag(base)
        self.assertEqual(t_base, "cnb-phase1-2026121600-ksu32767-aaaaaaaa-11111111")
        # Android 17 QPR2+ `-muzel` suffixed kernel_pixel_tag must be accepted cleanly
        t_muzel = cnb_publish_release.derive_tag({**base, "kernel_pixel_tag": "2026122600-muzel"})
        self.assertEqual(t_muzel, "cnb-phase1-2026122600-muzel-ksu32767-aaaaaaaa-11111111")
        # Different KSU version on same kernel -> distinct tag
        self.assertNotEqual(t_base, cnb_publish_release.derive_tag({**base, "ksu_version": "32777"}))
        # Different ephemeral signing cert (fresh RANDSTRUCT build) -> distinct tag
        self.assertNotEqual(t_base, cnb_publish_release.derive_tag({**base, "signing_cert_sha256": "2" * 64}))
        # Missing/malformed/non-muzel-family fields must fail closed
        for bad_override in (
            {"kernel_pixel_tag": "unknown"},
            {"kernel_pixel_tag": "2026122600-spacecraft"},
            {"kernel_pixel_tag": "2026122600-muzel-extra"},
            {"kernel_pixel_tag": "2026122600-muzel2"},
            {"ksu_version": "29999"},
            {"ksu_version": "32767a"},
            {"signing_cert_sha256": ""},
            {"signing_cert_sha256": "not-a-sha"},
        ):
            with self.assertRaises(SystemExit):
                cnb_publish_release.derive_tag({**base, **bad_override})

    def test_dry_run_accepts_muzel_suffixed_kernel_pixel_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            muzel_bi = (
                b"kernel_release=6.18.70-android17-6-g111111111111-dirty-muzel-4k\n"
                b"kernel_pixel_tag=2026122600-muzel\n"
                b"kernel_pixel_sha=" + b"a" * 40 + b"\nksu_version=32767\n"
                + f"signing_cert_sha256={self.DEFAULT_CERT_SHA}\nci_image_lz4_sha256={self.DEFAULT_IMG_SHA}\n".encode("ascii")
            )
            self._fixture(Path(tmp), build_info=muzel_bi)
            res = self._run(tmp)
            self.assertEqual(res.returncode, 0, res.stderr)
            expected_tag = f"cnb-phase1-2026122600-muzel-ksu32767-aaaaaaaa-{self.DEFAULT_CERT_SHA[:8]}"
            self.assertIn(expected_tag, res.stdout)

    def test_rejects_mismatched_signing_cert_or_image_sha_in_build_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_cert_bi = (
                b"kernel_release=6.18.1-muzel-4k\nkernel_pixel_tag=2026120100\n"
                b"kernel_pixel_sha=" + b"a" * 40 + b"\nksu_version=32767\n"
                + f"signing_cert_sha256={'0' * 64}\nci_image_lz4_sha256={self.DEFAULT_IMG_SHA}\n".encode("ascii")
            )
            self._fixture(Path(tmp), build_info=bad_cert_bi)
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("signing_cert_sha256", res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            bad_img_bi = (
                b"kernel_release=6.18.1-muzel-4k\nkernel_pixel_tag=2026120100\n"
                b"kernel_pixel_sha=" + b"a" * 40 + b"\nksu_version=32767\n"
                + f"signing_cert_sha256={self.DEFAULT_CERT_SHA}\nci_image_lz4_sha256={'f' * 64}\n".encode("ascii")
            )
            self._fixture(Path(tmp), build_info=bad_img_bi)
            res = self._run(tmp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("ci_image_lz4_sha256", res.stderr)

    def test_dry_run_never_prints_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._fixture(Path(tmp))
            secret = "s3cr3t-token-should-not-appear"
            res = self._run(tmp, extra_env={"CNB_TOKEN": secret})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn(secret, res.stdout + res.stderr)


class TestCnbDispatchReleaseTarget(unittest.TestCase):
    """The dispatch workflow must hand the CNB build a guaranteed-existing branch ref
    for the Release `target_commitish` (CNB Releases API rejects create without it)."""

    def test_dispatch_passes_release_target_branch(self):
        wf = (REPO_ROOT / ".github" / "workflows" / "cnb-first-dispatch.yml").read_text(encoding="utf-8")
        self.assertIn("RELEASE_TARGET_BRANCH", wf)
        self.assertIn('payload["RELEASE_TARGET_BRANCH"]', wf)
        self.assertIn("TARGET_BRANCH:", wf)


class TestCnbPublishTargetCommitish(unittest.TestCase):
    """Regression: CNB Releases API mandates `target_commitish` (HTTP 400 errcode
    2000001 without it). The resolver must be deterministic, injection-safe and the
    create-release request body must carry it."""

    def test_resolve_prefers_branch_over_sha(self):
        env = {
            "RELEASE_TARGET_BRANCH": "exp/some-branch",
            "RELEASE_TARGET_COMMITISH": "a" * 40,
            "CNB_COMMIT": "b" * 40,
            "CNB_BRANCH": "other",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(cnb_publish_release.resolve_target_commitish(), "exp/some-branch")

    def test_resolve_prefers_explicit_release_env(self):
        env = {
            "RELEASE_TARGET_BRANCH": "",
            "RELEASE_TARGET_COMMITISH": "a" * 40,
            "CNB_COMMIT": "b" * 40,
            "CNB_BRANCH": "some-branch",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(cnb_publish_release.resolve_target_commitish(), "a" * 40)

    def test_resolve_falls_back_to_cnb_branch_then_commit(self):
        # CNB_BRANCH (branch name) is preferred over CNB_COMMIT (sha); when branch is
        # absent, fall back to CNB_COMMIT.
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TARGET_BRANCH": "", "RELEASE_TARGET_COMMITISH": "", "CNB_BRANCH": "", "CNB_COMMIT": "c" * 40},
            clear=False,
        ):
            self.assertEqual(cnb_publish_release.resolve_target_commitish(), "c" * 40)
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TARGET_BRANCH": "", "RELEASE_TARGET_COMMITISH": "", "CNB_BRANCH": "exp/some-branch", "CNB_COMMIT": "c" * 40},
            clear=False,
        ):
            self.assertEqual(cnb_publish_release.resolve_target_commitish(), "exp/some-branch")

    def test_resolve_missing_fails_closed(self):
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TARGET_BRANCH": "", "RELEASE_TARGET_COMMITISH": "", "CNB_COMMIT": "", "CNB_BRANCH": ""},
            clear=False,
        ):
            with self.assertRaises(SystemExit):
                cnb_publish_release.resolve_target_commitish()

    def test_resolve_rejects_path_traversal(self):
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TARGET_BRANCH": "../../etc/passwd", "RELEASE_TARGET_COMMITISH": "", "CNB_COMMIT": "", "CNB_BRANCH": ""},
            clear=False,
        ):
            with self.assertRaises(SystemExit):
                cnb_publish_release.resolve_target_commitish()

    def test_resolve_rejects_literal_head(self):
        with mock.patch.dict(
            os.environ,
            {"RELEASE_TARGET_BRANCH": "HEAD", "RELEASE_TARGET_COMMITISH": "", "CNB_COMMIT": "", "CNB_BRANCH": ""},
            clear=False,
        ):
            with self.assertRaises(SystemExit):
                cnb_publish_release.resolve_target_commitish()

    def test_create_release_includes_target_commitish(self):
        captured = {}

        def fake_request(method, path, body=None):
            captured["method"] = method
            captured["path"] = path
            captured["body"] = body
            return 200, '{"id": "rel-123", "assets": []}'

        api = cnb_publish_release.CnbApi("https://api.example", "org/repo", "tok")
        api._request = fake_request  # type: ignore[assignment]
        api.create_release("cnb-phase1-x-aaaa", "name", "body", "d" * 40)
        self.assertEqual(captured["method"], "POST")
        self.assertTrue(captured["path"].endswith("/-/releases"))
        self.assertEqual(captured["body"]["target_commitish"], "d" * 40)
        self.assertEqual(captured["body"]["tag_name"], "cnb-phase1-x-aaaa")


class TestCnbPublishConfirmAuth(unittest.TestCase):
    """Regression: the CNB asset-upload *confirmation* endpoint (api.cnb.cool
    control plane) requires the bearer token; an unauthenticated POST returns
    HTTP 401 errcode 16 (observed in CNB run 51021342244). The presigned PUT host
    (asset.cnb.cool) must never receive the token."""

    def _resp(self, status):
        class _R:
            def __init__(self):
                self.status = status

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        return _R()

    def test_confirm_sends_bearer_to_cnb_api_host(self):
        seen = []

        def fake(req, timeout=0):
            seen.append((req.full_url, req.get_header("Authorization")))
            return self._resp(200)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok-abc")
        url = "https://api.cnb.cool/o/r/-/releases/1/asset-upload-confirmation/x/y"
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            status = api.confirm(url)
        self.assertEqual(status, 200)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], url)
        self.assertEqual(seen[0][1], "Bearer tok-abc")

    def test_confirm_never_sends_token_to_foreign_host(self):
        seen = []

        def fake(req, timeout=0):
            seen.append(req.get_header("Authorization"))
            return self._resp(204)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok-abc")
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            status = api.confirm("https://asset.cnb.cool/assets/t/xyz")
        self.assertEqual(status, 204)
        self.assertEqual(seen, [None])

    def test_confirm_propagates_http_error_status(self):
        def fake(req, timeout=0):
            raise urllib.error.HTTPError(req.full_url, 401, "unauth", {}, None)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok")
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            status = api.confirm("https://api.cnb.cool/x")
        self.assertEqual(status, 401)

    def test_confirm_token_sent_for_uppercase_host(self):
        seen = []

        def fake(req, timeout=0):
            seen.append(req.get_header("Authorization"))
            return self._resp(200)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok-abc")
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            api.confirm("https://API.CNB.COOL/x")
        self.assertEqual(seen, ["Bearer tok-abc"])

    def test_confirm_no_token_on_http_scheme_downgrade(self):
        seen = []

        def fake(req, timeout=0):
            seen.append(req.get_header("Authorization"))
            return self._resp(200)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok-abc")
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            api.confirm("http://api.cnb.cool/x")
        self.assertEqual(seen, [None])

    def test_confirm_no_token_on_userinfo_trick(self):
        seen = []

        def fake(req, timeout=0):
            seen.append(req.get_header("Authorization"))
            return self._resp(200)

        api = cnb_publish_release.CnbApi("https://api.cnb.cool", "o/r", "tok-abc")
        with mock.patch.object(cnb_publish_release.urllib.request, "urlopen", side_effect=fake):
            api.confirm("https://api.cnb.cool@evil.example/x")
        self.assertEqual(seen, [None])


class TestLinux61870AndPhase2Qpr2Hardening(unittest.TestCase):
    """Regression guards for Linux 6.18.70 Makefile anchor, avbroot >= 3.41.0 floor,
    Android 17 QPR2 SuperBlockDevice protobuf parity, and sync-to-cnb push retry."""

    def _extract_step5b_python(self) -> str:
        import re

        txt = (REPO_ROOT / "scripts" / "integrate_ksu.sh").read_text(encoding="utf-8")
        m = re.search(
            r'python3 - "\$\{COMMON_DIR\}/Makefile" <<\'PY\'\n(.*?)\nPY\n',
            txt,
            re.S,
        )
        self.assertIsNotNone(m, "Step 5b python heredoc not found in scripts/integrate_ksu.sh")
        return m.group(1)

    def test_integrate_ksu_step5b_handles_61867_and_61870_and_rejects_nested_if(self):
        py_code = self._extract_step5b_python()

        # 1. Linux 6.18.67 (2026121600): exact 3-line block + idempotent re-run
        mk_61867 = "endif\n\nifdef CONFIG_HEADERS_INSTALL\nprepare: headers\nendif\n\nPHONY += scripts_unifdef\n"
        with tempfile.TemporaryDirectory() as tmp:
            mk = Path(tmp, "Makefile")
            mk.write_text(mk_61867, encoding="utf-8")
            for _ in range(2):
                res = subprocess.run([sys.executable, "-c", py_code, str(mk)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            out = mk.read_text(encoding="utf-8")
            self.assertEqual(out.count("ksu_selinux_headers:"), 1)
            self.assertIn("ifdef CONFIG_HEADERS_INSTALL\nprepare: headers\nendif\n\nifdef CONFIG_KSU\n", out)

        # 2. Linux 6.18.70 (17-qpr2-muzel): scripts: scripts_unifdef inserted before endif
        mk_61870 = (
            "endif\n\nifdef CONFIG_HEADERS_INSTALL\nprepare: headers\n"
            "scripts: scripts_unifdef\nendif\n\nPHONY += scripts_unifdef\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            mk = Path(tmp, "Makefile")
            mk.write_text(mk_61870, encoding="utf-8")
            res = subprocess.run([sys.executable, "-c", py_code, str(mk)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            out = mk.read_text(encoding="utf-8")
            self.assertIn("scripts: scripts_unifdef\nendif\n\nifdef CONFIG_KSU\n", out)
            self.assertIn("prepare: ksu_selinux_headers\n", out)

        # 3. Fail closed on 0 matches (missing block / nested conditional / missing prepare: headers)
        #    or 2 matches (ambiguous duplicate CONFIG_HEADERS_INSTALL blocks)
        for bad_mk in (
            "all:\n\t@true\n",
            "ifdef CONFIG_HEADERS_INSTALL\nifdef FOO\nprepare: headers\nendif\nendif\n",
            "ifdef CONFIG_HEADERS_INSTALL\nscripts: scripts_unifdef\nendif\n",
            (
                "ifdef CONFIG_HEADERS_INSTALL\nprepare: headers\nendif\n\n"
                "ifdef CONFIG_HEADERS_INSTALL\nprepare: headers\nscripts: scripts_unifdef\nendif\n"
            ),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                mk = Path(tmp, "Makefile")
                mk.write_text(bad_mk, encoding="utf-8")
                res = subprocess.run([sys.executable, "-c", py_code, str(mk)], capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"Expected fail-closed for:\n{bad_mk}")

    def test_offline_patch_ota_enforces_avbroot_3_41_0_floor(self):
        script = str(REPO_ROOT / "scripts" / "offline_patch_ota.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for tool in ("afsr", "ksud", "lz4", "zstd", "tar"):
                p = fake_bin / tool
                p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)
            # Symlink real python3 so minimal PATH finds it deterministically
            os.symlink(sys.executable, fake_bin / "python3")

            fake_avbroot = fake_bin / "avbroot"
            # Intentionally point --ota-in to a nonexistent file so that passing the
            # avbroot version gate fails at the immediately following file-existence gate.
            args = [
                "bash", script,
                "--ota-in", str(root / "missing-ota.zip"),
                "--ci-dir", str(root / "missing-ci"),
                "--out-dir", str(root / "out"),
                "--key-avb", str(root / "avb.key"),
                "--pkmd-avb", str(root / "pkmd.bin"),
                "--key-ota", str(root / "ota.key"),
                "--cert-ota", str(root / "ota.crt"),
                "--unsafe-skip-official-verify",
                "--min-ver=2026121600",
                "--current-bootloader=deepspace-17.4-16433848",
            ]
            env = {"PATH": f"{fake_bin}:/usr/bin:/bin"}

            for bad_out, want_msg in (
                ("avbroot 3.40.0", "below minimum 3.41.0"),
                ("avbroot 3.9.0", "below minimum 3.41.0"),
                ("avbroot unknown", "Could not parse avbroot version"),
            ):
                fake_avbroot.write_text(f"#!/usr/bin/env bash\necho '{bad_out}'\n", encoding="utf-8")
                fake_avbroot.chmod(0o755)
                res = subprocess.run(args, env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(want_msg, res.stderr, f"Unexpected stderr for {bad_out!r}: {res.stderr}")

            for good_out in ("avbroot 3.41.0", "avbroot 3.41.1-rc1"):
                fake_avbroot.write_text(f"#!/usr/bin/env bash\necho '{good_out}'\n", encoding="utf-8")
                fake_avbroot.chmod(0o755)
                res = subprocess.run(args, env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("Required file not found", res.stderr, f"Expected to pass version gate for {good_out!r}: {res.stderr}")

    def test_verify_phase2_parity_parses_and_audits_17qpr2_super_block_devices(self):
        import struct
        import zipfile

        def enc_varint(n: int) -> bytes:
            out = bytearray()
            while True:
                b = n & 0x7F
                n >>= 7
                if n:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        def enc_field_varint(fno: int, val: int) -> bytes:
            return enc_varint((fno << 3) | 0) + enc_varint(val)

        def enc_field_bytes(fno: int, data: bytes) -> bytes:
            return enc_varint((fno << 3) | 2) + enc_varint(len(data)) + data

        def make_ota_zip(zip_path: Path, block_devices: list[tuple[str | None, int | None]]) -> None:
            new_info = enc_field_varint(1, 4096) + enc_field_bytes(2, b"\xaa" * 32)
            part = enc_field_bytes(1, b"boot") + enc_field_bytes(7, new_info) + enc_field_bytes(8, b"\x08\x00")
            grp = enc_field_bytes(1, b"google_dynamic_partitions") + enc_field_varint(2, 8_527_020_032) + enc_field_bytes(3, b"boot")
            dpm = enc_field_bytes(1, grp)
            for bname, bsize in block_devices:
                sbd = b""
                if bname is not None:
                    sbd += enc_field_bytes(1, bname.encode("utf-8"))
                if bsize is not None:
                    sbd += enc_field_varint(2, bsize)
                dpm += enc_field_bytes(9, sbd)
            manifest = (
                enc_field_bytes(13, part)
                + enc_field_varint(14, 1796535492)
                + enc_field_bytes(15, dpm)
                + enc_field_bytes(18, b"2026-12-05")
            )
            payload = b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0) + manifest
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("payload.bin", payload)

        with tempfile.TemporaryDirectory() as tmp:
            z_ok = Path(tmp, "ok.zip")
            make_ota_zip(z_ok, [("super", 8_589_934_592)])
            parsed = verify_phase2_parity.parse_ota_payload_manifest(z_ok)
            self.assertEqual(parsed["block_devices"], {"super": 8_589_934_592})

            # Duplicate SuperBlockDevice must fail closed
            z_dup = Path(tmp, "dup.zip")
            make_ota_zip(z_dup, [("super", 8_589_934_592), ("super", 8_589_934_592)])
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.parse_ota_payload_manifest(z_dup)
            self.assertIn("Duplicate SuperBlockDevice", str(ctx.exception))

            # Incomplete SuperBlockDevice (missing size) must fail closed
            z_inc = Path(tmp, "inc.zip")
            make_ota_zip(z_inc, [("super", None)])
            with self.assertRaises(RuntimeError) as ctx:
                verify_phase2_parity.parse_ota_payload_manifest(z_inc)
            self.assertIn("Incomplete SuperBlockDevice", str(ctx.exception))

        # Audit pair must accept matching block_devices and reject drifted block_devices
        base_parts = {
            **{fw: (1_048_576, f"{i:02x}" * 32, 0) for i, fw in enumerate(sorted(verify_phase2_parity.ARB_FIRMWARE_23_PARTITIONS))},
            "system": (1687474176, "77" * 32, 0),
            "vendor_boot": (67108864, "88" * 32, 0),
            "vbmeta": (8192, "99" * 32, 0),
        }
        orig_m = {
            "max_timestamp": 1796535492,
            "security_patch_level": "2026-12-05",
            "partitions": dict(base_parts),
            "groups": {"google_dynamic_partitions": (8_527_020_032, ["system"])},
            "block_devices": {"super": 8_589_934_592},
        }
        signed_ok = {**orig_m, "block_devices": {"super": 8_589_934_592}}
        verify_phase2_parity.audit_payload_manifest_pair(orig_m, signed_ok, label="rescue", is_root=False)

        signed_drift = {**orig_m, "block_devices": {"super": 4_294_967_296}}
        with self.assertRaises(RuntimeError) as ctx:
            verify_phase2_parity.audit_payload_manifest_pair(orig_m, signed_drift, label="root", is_root=True)
        self.assertIn("block_devices", str(ctx.exception))

    def test_sync_to_cnb_workflow_retries_concurrent_push_and_passes_bash_syntax(self):
        wf_path = REPO_ROOT / ".github" / "workflows" / "sync-to-cnb.yml"
        wf = wf_path.read_text(encoding="utf-8")
        self.assertIn("push_with_retry()", wf)
        self.assertIn("timeout 180s git push --force -o ci.skip cnb", wf)
        self.assertIn("delays=(3 6 12)", wf)
        self.assertIn('push_with_retry "branches"', wf)
        self.assertIn("push_with_retry \"tags\"", wf)

        # Extract the run: | block and verify bash -n passes
        lines = wf.splitlines()
        run_idx = next(i for i, ln in enumerate(lines) if ln.strip() == "run: |")
        indent = len(lines[run_idx]) - len(lines[run_idx].lstrip()) + 2
        body = []
        for ln in lines[run_idx + 1:]:
            if ln.strip() and (len(ln) - len(ln.lstrip())) < indent:
                break
            body.append(ln[indent:] if ln.strip() else "")
        res = subprocess.run(["bash", "-n"], input="\n".join(body) + "\n", capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"sync-to-cnb.yml run script failed bash -n: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
