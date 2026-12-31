#!/usr/bin/env python3
"""Resolve latest GrapheneOS Pixel 10 (frankel) Stable kernel tag and decide
whether a new Kleaf + KernelSU LKM build is required.

Design guarantees:
- Strictly follows official GrapheneOS Stable channel (never Alpha/Beta/Preview).
- Supports all 10-digit GrapheneOS release tags (including same-day hotfixes
  such as YYYYMMDD01/02; never hardcodes endswith("00")).
- Uses GrapheneOS/platform_manifest (device_google_laguna-kernels_6.18 — Pixel 10
  muzel's authoritative prebuilt kernel repo) as the source of truth so an Alpha
  kernel_pixel tag is NEVER mismatched onto a Stable OS release.
- Handles mid-week userland-only hotfixes cleanly by walking back up to 10
  platform_manifest tags to find an exact 40-char laguna-kernels_6.18 SHA match
  with an existing kernel_pixel tag (Fail-Closed if none matches or if upstream
  moves Pixel 10 off Linux 6.18).
- Keeps tiann/KernelSU pinned to an audited SHA (never blindly follows main HEAD),
  while reporting any newer official KernelSU GitHub Release in the summary.
- Deduplicates builds via deterministic tag:
    muzel-<os_version>-ksu-<ksu_version>-<scripts_sha8>
  hashing ONLY an explicit allowlist of kernel-build-affecting scripts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

DEFAULT_KSU_SHA = "fdd2012b811825045f757d6dc502707558f140f7"
DEFAULT_KSU_VERSION = "32767"

# Pixel 10 (frankel / muzel) authoritative prebuilt kernel repo in platform_manifest
LAGUNA_KERNEL_PROJECT = "device_google_laguna-kernels_6.18"
LAGUNA_KERNEL_PATH = "device/google/laguna-kernels/6.18"
LAGUNA_KERNEL_PREFIX = "device_google_laguna-kernels_"

# Explicit allowlist: ONLY scripts whose changes alter kernel/ksuinit build outputs.
# Editing resolve_upstream.py, offline_patch_ota.sh, docs, or lint workflows will
# never trigger an unnecessary 70-minute Kleaf rebuild.
BUILD_AFFECTING_SCRIPTS = (
    "build_ksuinit.sh",
    "export_ksu_symbols.py",
    "integrate_ksu.sh",
    "patch_ksu_mte.py",
    "sync_manifest.py",
    "verify_and_package.sh",
)

TAG_RE = re.compile(r"^[0-9]{10}$")
KERNEL_PIXEL_TAG_RE = re.compile(r"^[0-9]{10}(?:-muzel)?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
KSU_VERSION_INPUT_RE = re.compile(r"^[0-9]+$")
RELEASE_TAG_RE = re.compile(
    r"^muzel-(?P<kernel_tag>[0-9]{10})-ksu-(?P<ksu_ver>[0-9]+)-(?P<scripts>[0-9a-f]{8})$"
)
REQUIRED_RELEASE_ASSETS = frozenset(
    {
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
    }
)


def is_valid_ksu_version(value: str) -> bool:
    return bool(KSU_VERSION_INPUT_RE.fullmatch(value)) and int(value) >= 30000


def format_release_tag(kernel_pixel_tag: str, ksu_version: str, scripts_sha8: str) -> str:
    """Build canonical GitHub Release tag without `-muzel` stutter."""
    return f"muzel-{kernel_pixel_tag.removesuffix('-muzel')}-ksu-{ksu_version}-{scripts_sha8}"


PREBUILT_REV_RE = re.compile(r"(?:^|\b)prebuilt_kernel_rev=([0-9a-f]{40})\b", re.M)
PREBUILT_MANUAL_RE = re.compile(r"(?:^|\b)prebuilt_kernel_rev=manual\b", re.M)
KERNEL_TAG_RE = re.compile(r"(?:^|\b)kernel_pixel_tag=([0-9]{10}(?:-muzel)?)(?![A-Za-z0-9_-])", re.M)
KERNEL_SHA_RE = re.compile(r"(?:^|\b)kernel_pixel_sha=([0-9a-f]{40})\b", re.M)
KSU_SHA_RE = re.compile(r"(?:^|\b)ksu_sha=([0-9a-f]{40})\b", re.M)
KSU_VER_RE = re.compile(r"(?:^|\b)ksu_version=([0-9]+)\b", re.M)


def release_assets_complete(rel: dict, min_assets: int = 11) -> bool:
    """Fail-closed check: require all 11 exact release assets uploaded with non-zero size."""
    assets = rel.get("assets")
    if not isinstance(assets, list) or len(assets) < max(min_assets, len(REQUIRED_RELEASE_ASSETS)):
        return False
    by_name = {}
    for item in assets:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            by_name[item["name"]] = item
    if not REQUIRED_RELEASE_ASSETS.issubset(by_name):
        return False
    for name in REQUIRED_RELEASE_ASSETS:
        asset = by_name[name]
        if asset.get("state") != "uploaded":
            return False
        try:
            size = int(asset.get("size") or 0)
        except (TypeError, ValueError):
            return False
        if size <= 0:
            return False
    return True


def run_bounded(
    cmd: list[str],
    *,
    timeout: int,
    capture_output: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess with a hard timeout (own process group so children are killed)."""
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GIT_ASKPASS", "/bin/false")
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )
    pgid = proc.pid
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout=stdout or "", stderr=stderr or "")


def git_ls_remote_tags(repo_url: str, pattern: str, *, timeout: int = 60) -> str | None:
    """Run `git ls-remote <repo_url> <pattern>` without the GitHub REST API.

    Avoids the shared-IP unauthenticated 60 req/h rate limit that breaks
    CNB/GitHub CI hosts ("HTTP 403: API rate limit exceeded", CNB #cnb-met-1kac3s1kl).
    Returns stdout on success, or None when git fails/times out.
    """
    try:
        res = run_bounded(["git", "ls-remote", repo_url, pattern], timeout=timeout)
    except Exception as exc:
        print(f"WARN: git ls-remote {repo_url} {pattern} failed: {exc}", file=sys.stderr)
        return None
    if res.returncode != 0:
        err = (res.stderr or "").strip()[:300]
        print(f"WARN: git ls-remote {repo_url} {pattern} rc={res.returncode}: {err}", file=sys.stderr)
        return None
    return res.stdout


def http_get(url: str, headers: dict | None = None, allow_404: bool = False):
    req = urllib.request.Request(url, headers=headers or {})
    last_err = None
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            if allow_404 and exc.code == 404:
                return 404, ""
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                last_err = exc
                time.sleep(attempt * 2)
                continue
            body = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"HTTP {exc.code} fetching {url}: {body}") from exc
        except Exception as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(attempt * 2)
                continue
            raise RuntimeError(f"Network error fetching {url}: {exc}") from exc
    raise RuntimeError(f"Failed fetching {url}: {last_err}")


def gh_headers(raw: bool = False) -> dict:
    hdrs = {
        "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json",
        "User-Agent": "pixel10-gos-2b-kernel-ci",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


def fetch_frankel_stable() -> str:
    # Primary: official GrapheneOS overview.json
    try:
        _, raw = http_get(
            "https://releases.grapheneos.org/overview.json",
            headers={"User-Agent": "pixel10-gos-2b-kernel-ci"},
        )
        overview = json.loads(raw)
        ver = str(overview["frankel"]["stable"]).strip()
        if TAG_RE.match(ver):
            return ver
        raise RuntimeError(f"Unexpected frankel.stable in overview.json: {ver!r}")
    except Exception as primary_err:
        print(f"WARN: overview.json lookup failed ({primary_err}); trying frankel-stable", file=sys.stderr)

    # Fallback: official GrapheneOS frankel-stable metadata endpoint
    _, raw = http_get(
        "https://releases.grapheneos.org/frankel-stable",
        headers={"User-Agent": "pixel10-gos-2b-kernel-ci"},
    )
    first_tok = raw.strip().split()[0] if raw.strip() else ""
    if not TAG_RE.match(first_tok):
        raise RuntimeError(f"Invalid frankel-stable token: {first_tok!r}")
    return first_tok


def parse_laguna_kernel_rev(xml_text: str, manifest_tag: str) -> str:
    """Extract the 40-char revision of device_google_laguna-kernels_6.18.

    Fail-Closed with an explicit major-kernel-jump alert if GrapheneOS moves
    Pixel 10 (laguna) to a newer kernel series such as 6.19+.
    """
    root = ET.fromstring(xml_text)
    other_laguna: list[str] = []
    for proj in root.findall("project"):
        name = proj.attrib.get("name", "").strip()
        path = proj.attrib.get("path", "").strip()
        if name == LAGUNA_KERNEL_PROJECT or path == LAGUNA_KERNEL_PATH:
            rev = proj.attrib.get("revision", "").strip().lower()
            if not SHA_RE.match(rev):
                raise RuntimeError(
                    f"platform_manifest@{manifest_tag}: {LAGUNA_KERNEL_PROJECT} has non-SHA revision {rev!r}"
                )
            return rev
        if name.startswith(LAGUNA_KERNEL_PREFIX):
            other_laguna.append(name)

    if other_laguna:
        raise RuntimeError(
            f"MAJOR KERNEL BRANCH CHANGE in platform_manifest@{manifest_tag}: "
            f"{LAGUNA_KERNEL_PROJECT} was replaced by {sorted(other_laguna)}. "
            "Stop and adapt CI build scripts before building!"
        )
    raise RuntimeError(
        f"Project {LAGUNA_KERNEL_PROJECT} not found in GrapheneOS/platform_manifest@{manifest_tag}/default.xml"
    )


def fetch_manifest_laguna_rev(manifest_tag: str, allow_404: bool = False) -> str | None:
    # Primary: raw.githubusercontent.com serves the exact tag file without the
    # GitHub REST API rate limit (shared CI IPs hit HTTP 403 very easily).
    raw_url = f"https://raw.githubusercontent.com/GrapheneOS/platform_manifest/refs/tags/{manifest_tag}/default.xml"
    try:
        status, xml_text = http_get(
            raw_url,
            headers={"User-Agent": "pixel10-gos-2b-kernel-ci"},
            allow_404=allow_404,
        )
        if status == 404:
            return None
        return parse_laguna_kernel_rev(xml_text, manifest_tag)
    except RuntimeError as raw_err:
        if allow_404 and "HTTP 404" in str(raw_err):
            return None
        print(f"WARN: raw platform_manifest fetch failed ({raw_err}); trying GitHub API", file=sys.stderr)

    # Fallback: GitHub Contents API with raw media type (>1 MiB safe)
    status, xml_text = http_get(
        f"https://api.github.com/repos/GrapheneOS/platform_manifest/contents/default.xml?ref=refs/tags/{manifest_tag}",
        headers=gh_headers(raw=True),
        allow_404=allow_404,
    )
    if status == 404:
        return None
    return parse_laguna_kernel_rev(xml_text, manifest_tag)


def deref_tag_sha(repo: str, tag: str, allow_404: bool = False) -> str | None:
    # Primary: git ls-remote resolves annotated/lightweight tags without the
    # GitHub REST API (avoids shared-IP HTTP 403 rate limits on CI hosts).
    repo_url = f"https://github.com/{repo}.git"
    # IMPORTANT: use the `*` glob so git also prints the peeled `^{}` line for
    # annotated tags (exact pattern `refs/tags/X` prints only the tag object).
    out = git_ls_remote_tags(
        repo_url,
        f"refs/tags/{tag}*",
        timeout=60,
    )
    if out is not None:
        peeled = None
        direct = None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            sha_candidate, ref = parts[0].strip().lower(), parts[1].strip()
            if not SHA_RE.match(sha_candidate):
                continue
            if ref == f"refs/tags/{tag}^{{}}":
                peeled = sha_candidate
            elif ref == f"refs/tags/{tag}":
                direct = sha_candidate
        resolved = peeled or direct
        if resolved:
            return resolved
        if not allow_404:
            # git succeeded but tag absent: mirror API 404 semantics (None)
            return None
        return None

    # Fallback: GitHub API
    status, raw = http_get(
        f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}",
        headers=gh_headers(),
        allow_404=allow_404,
    )
    if status == 404:
        return None
    obj = json.loads(raw)["object"]
    if obj["type"] == "tag":
        _, tag_raw = http_get(obj["url"], headers=gh_headers())
        obj = json.loads(tag_raw)["object"]
    if obj["type"] != "commit":
        raise RuntimeError(f"Tag {repo}@{tag} resolved to unexpected type {obj['type']}")
    sha = obj["sha"].strip().lower()
    if not SHA_RE.match(sha):
        raise RuntimeError(f"Invalid commit SHA for {repo}@{tag}: {sha!r}")
    return sha


def resolve_kernel_pixel_tag(os_ver: str) -> tuple[str, str] | None:
    """Resolve a 10-digit GrapheneOS OS version to (kernel_pixel_tag, commit_sha).

    Starting with 2026122600 (Android 17 QPR2), GrapheneOS splits kernel_pixel
    tags by device family (`<ver>-muzel` for Pixel 10, `<ver>-spacecraft` for
    other families). Always probe `<os_ver>-muzel` FIRST, then fall back to
    legacy bare `<os_ver>` (<= 2026121600). Never accept `-spacecraft` or
    arbitrary suffixes.
    """
    if not TAG_RE.fullmatch(os_ver):
        raise ValueError(f"Expected 10-digit OS version, got {os_ver!r}")
    for candidate in (f"{os_ver}-muzel", os_ver):
        sha = deref_tag_sha("GrapheneOS/kernel_pixel", candidate, allow_404=True)
        if sha:
            return candidate, sha
    return None


def list_prior_manifest_tags(target_ver: str, limit: int = 10) -> list[str]:
    """Return up to `limit` 10-digit platform_manifest tags strictly older than target_ver."""
    year = int(target_ver[:4])
    years = [year] if int(target_ver[4:6]) > 1 else [year, year - 1]
    tags: set[str] = set()
    for y in years:
        try:
            status, raw = http_get(
                f"https://api.github.com/repos/GrapheneOS/platform_manifest/git/matching-refs/tags/{y}",
                headers=gh_headers(),
                allow_404=True,
            )
            if status == 200 and raw.strip():
                for item in json.loads(raw):
                    name = item.get("ref", "").rsplit("/", 1)[-1]
                    if TAG_RE.match(name) and int(name) < int(target_ver):
                        tags.add(name)
                continue
        except Exception as exc:
            print(f"WARN: GitHub API matching-refs failed ({exc}); falling back to git ls-remote", file=sys.stderr)

        # Fallback: git ls-remote --tags avoids GitHub REST API rate limits
        try:
            res = run_bounded(
                [
                    "git",
                    "ls-remote",
                    "--tags",
                    "https://github.com/GrapheneOS/platform_manifest.git",
                ],
                timeout=90,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    name = parts[1].strip().removeprefix("refs/tags/").removesuffix("^{}")
                    if TAG_RE.match(name) and int(name) < int(target_ver):
                        tags.add(name)
        except Exception as exc:
            print(f"WARN: git ls-remote fallback failed ({exc})", file=sys.stderr)
    return sorted(tags, key=int, reverse=True)[:limit]


def find_reusable_release(
    repo: str,
    prebuilt_kernel_rev: str,
    ksu_sha: str,
    ksu_version: str,
    scripts_sha8: str,
) -> dict | None:
    """Check recent published Releases for one matching the exact laguna kernel SHA & build config."""
    if not repo:
        print("WARN: GITHUB_REPOSITORY is unset; Release reuse lookup is disabled", file=sys.stderr)
        return None
    try:
        status, raw = http_get(
            f"https://api.github.com/repos/{repo}/releases?per_page=50",
            headers=gh_headers(),
            allow_404=True,
        )
    except Exception as exc:
        print(f"WARN: Release reuse lookup failed ({exc}); continuing with build", file=sys.stderr)
        return None
    if status != 200 or not raw.strip():
        return None

    try:
        releases = json.loads(raw)
    except Exception:
        return None
    if not isinstance(releases, list):
        return None

    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft") or rel.get("prerelease"):
            continue
        if not release_assets_complete(rel):
            continue
        rel_tag = str(rel.get("tag_name", "")).strip()
        m_tag = RELEASE_TAG_RE.fullmatch(rel_tag)
        if not m_tag:
            continue
        if m_tag.group("ksu_ver") != ksu_version or m_tag.group("scripts") != scripts_sha8:
            continue
        body = str(rel.get("body", "") or "")
        m_rev = PREBUILT_REV_RE.search(body)
        if not m_rev or m_rev.group(1) != prebuilt_kernel_rev:
            continue
        m_ksu = KSU_SHA_RE.search(body)
        if not m_ksu or m_ksu.group(1) != ksu_sha:
            continue
        m_kv = KSU_VER_RE.search(body)
        if not m_kv or m_kv.group(1) != ksu_version:
            continue
        m_kt = KERNEL_TAG_RE.search(body)
        m_ks = KERNEL_SHA_RE.search(body)
        if m_kt and m_ks and m_kt.group(1).removesuffix("-muzel") == m_tag.group("kernel_tag"):
            return {
                "release_tag": rel_tag,
                "kernel_pixel_tag": m_kt.group(1),
                "kernel_pixel_sha": m_ks.group(1),
            }
    return None


def resolve_kernel_via_manifest(
    frankel_stable: str,
    prebuilt_kernel_rev: str,
) -> tuple[str, str, str]:
    """Resolve exact GrapheneOS/kernel_pixel (tag, sha, source_mode) with zero Alpha drift.

    1. Direct exact tag lookup via resolve_kernel_pixel_tag(<frankel_stable>)
       (probing `<frankel_stable>-muzel` first, then legacy `<frankel_stable>`).
    2. If missing (e.g. userland-only hotfix), walk back up to 10 prior
       platform_manifest tags while device_google_laguna-kernels_6.18 revision
       is BIT-FOR-BIT EQUAL to prebuilt_kernel_rev until a matching kernel_pixel
       tag (`<prior>-muzel` or legacy `<prior>`) is found.
    3. Fail-Closed if none exists — NEVER guess using `<= stable_ver`.
    """
    direct = resolve_kernel_pixel_tag(frankel_stable)
    if direct:
        return direct[0], direct[1], "exact"

    for prior_tag in list_prior_manifest_tags(frankel_stable, limit=10):
        prior_rev = fetch_manifest_laguna_rev(prior_tag, allow_404=True)
        if prior_rev is None:
            # Missing/404 manifest is not evidence of a kernel boundary; keep walking back
            continue
        if prior_rev != prebuilt_kernel_rev:
            # Walked past the kernel boundary; older releases use a different kernel
            break
        prior_resolved = resolve_kernel_pixel_tag(prior_tag)
        if prior_resolved:
            return prior_resolved[0], prior_resolved[1], "manifest-matched"

    raise RuntimeError(
        f"Fail-Closed: GrapheneOS/kernel_pixel has no exact tag ({frankel_stable}-muzel or {frankel_stable}) "
        f"for frankel-stable={frankel_stable} "
        f"and no prior platform_manifest tag sharing {LAGUNA_KERNEL_PROJECT}={prebuilt_kernel_rev} "
        "has a matching kernel_pixel tag. Verify upstream manually and trigger via workflow_dispatch."
    )


def fetch_latest_ksu_release() -> str:
    try:
        _, raw = http_get(
            "https://api.github.com/repos/tiann/KernelSU/releases/latest",
            headers=gh_headers(),
        )
        return str(json.loads(raw).get("tag_name", "unknown"))
    except Exception as exc:
        print(f"WARN: Could not query latest tiann/KernelSU release: {exc}", file=sys.stderr)
        return "unknown"


def compute_scripts_sha8(scripts_dir: str) -> str:
    """Hash ONLY the explicit allowlist of kernel/ksuinit build-affecting scripts."""
    h = hashlib.sha256()
    for rel in BUILD_AFFECTING_SCRIPTS:
        full = os.path.join(scripts_dir, rel)
        if not os.path.isfile(full):
            raise RuntimeError(f"Missing required build-affecting script for scripts_sha8: {full}")
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        with open(full, "rb") as fh:
            h.update(fh.read())
        h.update(b"\x00")
    return h.hexdigest()[:8]


def release_exists(
    repo: str,
    tag: str,
    expected_ksu_sha: str | None = None,
    expected_prebuilt_rev: str | None = None,
    expected_kernel_sha: str | None = None,
    min_assets: int = 11,
) -> bool:
    if not repo:
        print("WARN: GITHUB_REPOSITORY is unset; Release deduplication is disabled", file=sys.stderr)
        return False
    try:
        status, raw = http_get(
            f"https://api.github.com/repos/{repo}/releases/tags/{tag}",
            headers=gh_headers(),
            allow_404=True,
        )
    except Exception as exc:
        print(f"WARN: Release existence check failed ({exc}); treating as absent", file=sys.stderr)
        return False
    if status != 200:
        return False
    try:
        rel = json.loads(raw)
        if not isinstance(rel, dict):
            return False
        body = str(rel.get("body", "") or "")
    except Exception:
        return False
    if rel.get("draft") or rel.get("prerelease"):
        return False
    if str(rel.get("tag_name") or "").strip() != tag:
        return False
    if not release_assets_complete(rel, min_assets=min_assets):
        return False
    if expected_ksu_sha:
        m_ksu = KSU_SHA_RE.search(body)
        if not m_ksu or m_ksu.group(1) != expected_ksu_sha:
            return False
    if expected_prebuilt_rev is not None:
        if expected_prebuilt_rev == "manual":
            if not PREBUILT_MANUAL_RE.search(body):
                return False
        elif SHA_RE.match(expected_prebuilt_rev):
            m_rev = PREBUILT_REV_RE.search(body)
            if not m_rev or m_rev.group(1) != expected_prebuilt_rev:
                return False
        else:
            return False
    if expected_kernel_sha is not None:
        if not SHA_RE.match(expected_kernel_sha):
            return False
        m_ks = KERNEL_SHA_RE.search(body)
        if not m_ks or m_ks.group(1) != expected_kernel_sha:
            return False
    return True


def main() -> int:
    input_tag = os.environ.get("INPUT_KERNEL_TAG", "").strip()
    input_sha = os.environ.get("INPUT_KERNEL_SHA", "").strip().lower()
    ksu_sha = (os.environ.get("INPUT_KSU_SHA", "").strip() or DEFAULT_KSU_SHA).lower()
    ksu_version = os.environ.get("INPUT_KSU_VERSION", "").strip() or DEFAULT_KSU_VERSION
    force_build = os.environ.get("INPUT_FORCE_BUILD", "false").strip().lower() == "true"
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    scripts_dir = os.environ.get("SCRIPTS_DIR", "scripts").strip()

    if not SHA_RE.match(ksu_sha):
        raise SystemExit(f"ERROR: Invalid ksu_sha: {ksu_sha!r}")
    if not is_valid_ksu_version(ksu_version):
        raise SystemExit(f"ERROR: Invalid ksu_version: {ksu_version!r}")

    scripts_sha8 = compute_scripts_sha8(scripts_dir)
    ksu_latest_release = fetch_latest_ksu_release()

    if input_tag:
        if not KERNEL_PIXEL_TAG_RE.fullmatch(input_tag):
            raise SystemExit(f"ERROR: Invalid kernel_pixel_tag: {input_tag!r}")
        os_ver = input_tag[:10]
        frankel_stable = os_ver
        if input_tag.endswith("-muzel"):
            kernel_pixel_tag = input_tag
            kernel_pixel_sha = deref_tag_sha("GrapheneOS/kernel_pixel", kernel_pixel_tag, allow_404=True)
            if not kernel_pixel_sha:
                raise SystemExit(f"ERROR: Tag {kernel_pixel_tag} not found in GrapheneOS/kernel_pixel")
        else:
            resolved = resolve_kernel_pixel_tag(os_ver)
            if not resolved:
                raise SystemExit(
                    f"ERROR: Tag {os_ver}-muzel or {os_ver} not found in GrapheneOS/kernel_pixel"
                )
            kernel_pixel_tag, kernel_pixel_sha = resolved
        if input_sha and input_sha != kernel_pixel_sha:
            raise SystemExit(
                f"ERROR: Provided kernel_pixel_sha ({input_sha}) != actual tag SHA ({kernel_pixel_sha})"
            )
        prebuilt_kernel_rev = fetch_manifest_laguna_rev(os_ver, allow_404=True) or "manual"
        kernel_source_mode = "manual"
        release_tag = format_release_tag(kernel_pixel_tag, ksu_version, scripts_sha8)

        if force_build:
            should_build = True
            reason = "force_build=true requested"
        elif release_exists(repo, release_tag, ksu_sha, prebuilt_kernel_rev, kernel_pixel_sha):
            should_build = False
            reason = f"GitHub Release {release_tag} already exists (metadata & assets verified)"
        else:
            should_build = True
            reason = f"manual target {release_tag}"
    else:
        frankel_stable = fetch_frankel_stable()
        prebuilt_kernel_rev = fetch_manifest_laguna_rev(frankel_stable)
        assert prebuilt_kernel_rev is not None

        # Fast-path: if exact kernel_pixel tag (`<ver>-muzel` or legacy `<ver>`) does not
        # exist and an existing Release already built this exact laguna-kernels_6.18 SHA
        # + KSU + scripts, skip cleanly.
        direct = resolve_kernel_pixel_tag(frankel_stable)
        if direct:
            kernel_pixel_tag, kernel_pixel_sha = direct
            kernel_source_mode = "exact"
            release_tag = format_release_tag(kernel_pixel_tag, ksu_version, scripts_sha8)
            if force_build:
                should_build = True
                reason = "force_build=true requested"
            elif release_exists(repo, release_tag, ksu_sha, prebuilt_kernel_rev, kernel_pixel_sha):
                should_build = False
                reason = f"GitHub Release {release_tag} already exists (metadata & assets verified)"
            else:
                should_build = True
                reason = f"new target {release_tag} (frankel-stable={frankel_stable})"
        else:
            reusable = None if force_build else find_reusable_release(
                repo, prebuilt_kernel_rev, ksu_sha, ksu_version, scripts_sha8
            )
            if reusable:
                kernel_pixel_tag = reusable["kernel_pixel_tag"]
                kernel_pixel_sha = reusable["kernel_pixel_sha"]
                release_tag = reusable["release_tag"]
                kernel_source_mode = "userland-only-reuse"
                should_build = False
                reason = (
                    f"userland-only GrapheneOS stable update ({frankel_stable}); "
                    f"{LAGUNA_KERNEL_PROJECT}={prebuilt_kernel_rev[:12]} unchanged; "
                    f"reuse Release {release_tag} with --allow-userland-only-reuse"
                )
            else:
                kernel_pixel_tag, kernel_pixel_sha, kernel_source_mode = resolve_kernel_via_manifest(
                    frankel_stable, prebuilt_kernel_rev
                )
                release_tag = format_release_tag(kernel_pixel_tag, ksu_version, scripts_sha8)
                if force_build:
                    should_build = True
                    reason = f"force_build=true requested ({kernel_source_mode})"
                elif release_exists(repo, release_tag, ksu_sha, prebuilt_kernel_rev, kernel_pixel_sha):
                    should_build = False
                    reason = (
                        f"userland-only GrapheneOS stable update ({frankel_stable}); "
                        f"matching kernel Release {release_tag} already exists"
                    )
                else:
                    should_build = True
                    reason = (
                        f"new target {release_tag} via {kernel_source_mode} "
                        f"(frankel-stable={frankel_stable}, laguna={prebuilt_kernel_rev[:12]})"
                    )

    outputs = {
        "should_build": "true" if should_build else "false",
        "reason": reason,
        "frankel_stable": frankel_stable,
        "prebuilt_kernel_rev": prebuilt_kernel_rev,
        "kernel_pixel_tag": kernel_pixel_tag,
        "kernel_pixel_sha": kernel_pixel_sha,
        "kernel_source_mode": kernel_source_mode,
        "ksu_sha": ksu_sha,
        "ksu_version": ksu_version,
        "scripts_sha8": scripts_sha8,
        "release_tag": release_tag,
        "ksu_latest_release": ksu_latest_release,
    }

    for k, v in outputs.items():
        print(f"{k}={v}")

    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if gh_sum:
        with open(gh_sum, "a", encoding="utf-8") as fh:
            fh.write("## Weekly Update Check Summary\n\n")
            fh.write("| Field | Value |\n| :--- | :--- |\n")
            fh.write(f"| Decision | **{'BUILD' if should_build else 'SKIP'}** ({reason}) |\n")
            fh.write(f"| GrapheneOS `frankel-stable` | `{frankel_stable}` |\n")
            fh.write(f"| `{LAGUNA_KERNEL_PROJECT}` | `{prebuilt_kernel_rev}` |\n")
            fh.write(f"| `GrapheneOS/kernel_pixel` | `{kernel_pixel_tag}` (`{kernel_pixel_sha}`, mode=`{kernel_source_mode}`) |\n")
            fh.write(f"| Pinned `tiann/KernelSU` | `{ksu_sha}` (`KSU_VERSION={ksu_version}`) |\n")
            fh.write(f"| Latest `tiann/KernelSU` Release | `{ksu_latest_release}` (informational) |\n")
            fh.write(f"| Build Scripts Hash (allowlist) | `{scripts_sha8}` |\n")
            fh.write(f"| Target Release Tag | `{release_tag}` |\n\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
