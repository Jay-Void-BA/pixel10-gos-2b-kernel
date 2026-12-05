#!/usr/bin/env python3
"""Resolve latest GrapheneOS Pixel 10 (frankel) Stable kernel tag and decide
whether a new Kleaf + KernelSU LKM build is required.

Design guarantees:
- Strictly follows official GrapheneOS Stable channel (never Alpha/Beta/Preview).
- Always resolves to an exact 10-digit kernel_pixel tag + 40-char commit SHA.
- Keeps tiann/KernelSU pinned to an audited SHA (never blindly follows main HEAD),
  while reporting any newer official KernelSU GitHub Release in the summary.
- Deduplicates builds via deterministic tag:
    muzel-<kernel_pixel_tag>-ksu-<ksu_version>-<scripts_sha8>
  against existing GitHub Releases (and the locally verified baseline tag).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

DEFAULT_KSU_SHA = "4fa3fc726a2f21a62c6a13601027ec32bdc2ff57"
DEFAULT_KSU_VERSION = "32747"
BASELINE_SKIP_TAG = "2026113000"

TAG_RE = re.compile(r"^[0-9]{10}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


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


def gh_headers() -> dict:
    hdrs = {
        "Accept": "application/vnd.github+json",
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
        if TAG_RE.match(ver) and ver.endswith("00"):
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
    if not (TAG_RE.match(first_tok) and first_tok.endswith("00")):
        raise RuntimeError(f"Invalid frankel-stable token: {first_tok!r}")
    return first_tok


def deref_tag_sha(repo: str, tag: str) -> str:
    _, raw = http_get(
        f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}",
        headers=gh_headers(),
    )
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


def find_matching_kernel_tag(stable_ver: str) -> str:
    _, raw = http_get(
        "https://api.github.com/repos/GrapheneOS/kernel_pixel/tags?per_page=40",
        headers=gh_headers(),
    )
    tags = [
        t["name"]
        for t in json.loads(raw)
        if TAG_RE.match(t.get("name", "")) and t["name"].endswith("00")
    ]
    if not tags:
        raise RuntimeError("No valid 10-digit tags found in GrapheneOS/kernel_pixel")
    candidates = sorted((t for t in tags if int(t) <= int(stable_ver)), key=int, reverse=True)
    if not candidates:
        raise RuntimeError(
            f"No GrapheneOS/kernel_pixel tag <= frankel-stable ({stable_ver}); available={tags[:10]}"
        )
    return candidates[0]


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
    h = hashlib.sha256()
    for root, dirs, files in os.walk(scripts_dir):
        dirs.sort()
        for fn in sorted(files):
            # Exclude the update-checker itself so check-only edits never force a kernel rebuild
            if fn == "resolve_upstream.py":
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, scripts_dir).replace(os.sep, "/")
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            with open(full, "rb") as fh:
                h.update(fh.read())
            h.update(b"\x00")
    return h.hexdigest()[:8]


def release_exists(repo: str, tag: str) -> bool:
    if not repo:
        return False
    status, _ = http_get(
        f"https://api.github.com/repos/{repo}/releases/tags/{tag}",
        headers=gh_headers(),
        allow_404=True,
    )
    return status == 200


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
    if not ksu_version.isdigit() or int(ksu_version) < 30000:
        raise SystemExit(f"ERROR: Invalid ksu_version: {ksu_version!r}")

    if input_tag:
        if not TAG_RE.match(input_tag):
            raise SystemExit(f"ERROR: Invalid kernel_pixel_tag: {input_tag!r}")
        frankel_stable = input_tag
        kernel_pixel_tag = input_tag
        kernel_pixel_sha = deref_tag_sha("GrapheneOS/kernel_pixel", kernel_pixel_tag)
        if input_sha and input_sha != kernel_pixel_sha:
            raise SystemExit(
                f"ERROR: Provided kernel_pixel_sha ({input_sha}) != actual tag SHA ({kernel_pixel_sha})"
            )
    else:
        frankel_stable = fetch_frankel_stable()
        kernel_pixel_tag = find_matching_kernel_tag(frankel_stable)
        kernel_pixel_sha = deref_tag_sha("GrapheneOS/kernel_pixel", kernel_pixel_tag)

    scripts_sha8 = compute_scripts_sha8(scripts_dir)
    release_tag = f"muzel-{kernel_pixel_tag}-ksu-{ksu_version}-{scripts_sha8}"
    ksu_latest_release = fetch_latest_ksu_release()

    if force_build:
        should_build = True
        reason = "force_build=true requested"
    elif (
        not input_tag
        and kernel_pixel_tag == BASELINE_SKIP_TAG
        and ksu_sha == DEFAULT_KSU_SHA
    ):
        should_build = False
        reason = f"baseline {BASELINE_SKIP_TAG} already built and verified; waiting for newer frankel-stable"
    elif release_exists(repo, release_tag):
        should_build = False
        reason = f"GitHub Release {release_tag} already exists"
    else:
        should_build = True
        reason = f"new target {release_tag} (frankel-stable={frankel_stable})"

    outputs = {
        "should_build": "true" if should_build else "false",
        "reason": reason,
        "frankel_stable": frankel_stable,
        "kernel_pixel_tag": kernel_pixel_tag,
        "kernel_pixel_sha": kernel_pixel_sha,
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
            fh.write(f"| `GrapheneOS/kernel_pixel` | `{kernel_pixel_tag}` (`{kernel_pixel_sha}`) |\n")
            fh.write(f"| Pinned `tiann/KernelSU` | `{ksu_sha}` (`KSU_VERSION={ksu_version}`) |\n")
            fh.write(f"| Latest `tiann/KernelSU` Release | `{ksu_latest_release}` (informational) |\n")
            fh.write(f"| Target Release Tag | `{release_tag}` |\n\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
