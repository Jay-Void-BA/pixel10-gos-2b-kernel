#!/usr/bin/env python3
"""Sync Kleaf manifest dependencies resiliently when GrapheneOS renames or
deletes an upstream branch (e.g. 17-muzel -> 17-qpr2-muzel) while keeping the
exact pinned 40-char commit SHA available on GitHub.

Design guarantees:
- Read-only on `aosp_manifest.xml`; writes temporary sanitized manifest outside
  `kernel_pixel` so the repo working tree stays clean.
- Pre-checks ONLY `remote="grapheneos"` projects (typically 3 repos, < 1s) via
  `git ls-remote --heads` so android.googlesource.com is never extra-probed
  (avoids AOSP HTTP 429).
- Distinguishes missing branch (`rc == 0` + empty stdout) from network errors
  (`rc != 0`, retried 3x then Fail-Closed).
- For any project whose upstream branch was renamed/deleted, fetches the EXACT
  pinned 40-char revision SHA via `git fetch --depth=1 --no-tags` (no partial
  clone promisor remote that could fail inside Bazel's offline sandbox),
  hard-asserts `git rev-parse HEAD == revision`, and recreates every
  `<linkfile>` and `<copyfile>` declared in `aosp_manifest.xml` with strict
  in-workspace path-containment checks.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
GRAPHENEOS_REMOTE = "grapheneos"


def parse_manifest_remotes(root: ET.Element) -> tuple[dict[str, str], str]:
    remotes: dict[str, str] = {}
    for rem in root.findall("remote"):
        name = rem.attrib.get("name", "").strip()
        fetch = rem.attrib.get("fetch", "").strip()
        if name and fetch:
            remotes[name] = fetch.rstrip("/") + "/"
    default_el = root.find("default")
    default_remote = default_el.attrib.get("remote", "").strip() if default_el is not None else ""
    return remotes, default_remote


def project_in_group(proj: ET.Element, group: str) -> bool:
    groups_attr = proj.attrib.get("groups", "").strip()
    if not groups_attr:
        return True
    groups = {g.strip() for g in groups_attr.split(",") if g.strip()}
    return group in groups


def normalize_head_ref(upstream: str) -> str:
    upstream = upstream.strip()
    if upstream.startswith("refs/heads/"):
        return upstream
    return f"refs/heads/{upstream}"


def remote_branch_exists(repo_url: str, head_ref: str) -> bool:
    """Return True if `head_ref` exists on `repo_url`, False if absent.

    Retries transient network errors (non-zero exit code) up to 3 times and
    fails closed rather than misclassifying a network glitch as a missing branch.
    """
    last_err = ""
    for attempt in range(1, 4):
        res = subprocess.run(
            ["git", "ls-remote", "--heads", repo_url, head_ref],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode == 0:
            return bool(res.stdout.strip())
        last_err = res.stderr.strip()
        if attempt < 3:
            time.sleep(attempt * 3)
    raise RuntimeError(f"git ls-remote failed for {repo_url} ({head_ref}): {last_err}")


def partition_manifest(
    manifest_xml: str,
    branch_checker=remote_branch_exists,
    required_group: str = "dependencies",
) -> tuple[str, list[dict]]:
    """Return (sanitized_manifest_xml, direct_sha_projects).

    Any `remote="grapheneos"` project in `required_group` with a 40-char SHA
    `revision` whose `upstream` branch no longer exists on the remote is moved
    to `direct_sha_projects` (preserving all `<linkfile>` and `<copyfile>`
    children) and removed from `sanitized_manifest_xml`.
    """
    root = ET.fromstring(manifest_xml)
    remotes, default_remote = parse_manifest_remotes(root)
    direct_projects: list[dict] = []
    to_remove: list[ET.Element] = []

    for proj in list(root.findall("project")):
        if not project_in_group(proj, required_group):
            continue
        remote_name = proj.attrib.get("remote", default_remote).strip()
        if remote_name != GRAPHENEOS_REMOTE:
            continue
        rev = proj.attrib.get("revision", "").strip().lower()
        upstream = proj.attrib.get("upstream", "").strip()
        if not SHA_RE.match(rev) or not upstream:
            continue
        name = proj.attrib.get("name", "").strip()
        path = proj.attrib.get("path", name).strip()
        fetch_base = remotes.get(remote_name)
        if not fetch_base:
            raise RuntimeError(f"Unknown remote {remote_name!r} for project {name!r}")
        repo_url = fetch_base + name
        head_ref = normalize_head_ref(upstream)

        if branch_checker(repo_url, head_ref):
            continue

        linkfiles = [
            {"src": lf.attrib["src"].strip(), "dest": lf.attrib["dest"].strip()}
            for lf in proj.findall("linkfile")
            if lf.attrib.get("src") and lf.attrib.get("dest")
        ]
        copyfiles = [
            {"src": cf.attrib["src"].strip(), "dest": cf.attrib["dest"].strip()}
            for cf in proj.findall("copyfile")
            if cf.attrib.get("src") and cf.attrib.get("dest")
        ]
        direct_projects.append({
            "name": name,
            "path": path,
            "url": repo_url,
            "revision": rev,
            "missing_upstream": head_ref,
            "linkfiles": linkfiles,
            "copyfiles": copyfiles,
        })
        to_remove.append(proj)

    for proj in to_remove:
        root.remove(proj)

    sanitized_xml = ET.tostring(root, encoding="unicode", xml_declaration=True)
    return sanitized_xml, direct_projects


def ensure_within_workspace(workspace: Path, target: Path | str, *, allow_root: bool = False) -> Path:
    ws_resolved = workspace.resolve()
    t = Path(target)
    if t.is_absolute():
        normalized = Path(os.path.normpath(str(t)))
    else:
        normalized = Path(os.path.normpath(str(ws_resolved / t)))
    if os.path.commonpath([str(ws_resolved), str(normalized)]) != str(ws_resolved):
        raise RuntimeError(f"Path escapes workspace: {target} (workspace={ws_resolved})")
    if not allow_root and normalized == ws_resolved:
        raise RuntimeError(f"Path resolves to workspace root (forbidden): {target}")
    return normalized


def ensure_src_within_project(proj_root: Path, src_rel: str) -> Path:
    proj_resolved = proj_root.resolve()
    src_abs = (proj_resolved / src_rel).resolve()
    if os.path.commonpath([str(proj_resolved), str(src_abs)]) != str(proj_resolved):
        raise RuntimeError(f"Source path escapes project root: {src_rel} (proj_root={proj_resolved})")
    return src_abs


def apply_link_and_copy_files(workspace: Path, proj_path: str, linkfiles: list[dict], copyfiles: list[dict]) -> None:
    ws_resolved = workspace.resolve()
    proj_root = ensure_within_workspace(ws_resolved, proj_path).resolve()
    for lf in linkfiles:
        src_abs = ensure_src_within_project(proj_root, lf["src"])
        if not src_abs.exists():
            raise RuntimeError(f"Missing linkfile source after checkout: {src_abs}")
        dest_safe = ensure_within_workspace(ws_resolved, lf["dest"])
        dest_safe.parent.mkdir(parents=True, exist_ok=True)
        # Re-verify resolved parent after mkdir (blocks symlink parent escape)
        ensure_within_workspace(ws_resolved, dest_safe.parent.resolve() / dest_safe.name)
        if dest_safe.is_symlink() or dest_safe.exists():
            if dest_safe.is_dir() and not dest_safe.is_symlink():
                shutil.rmtree(dest_safe)
            else:
                dest_safe.unlink()
        rel_target = os.path.relpath(src_abs, dest_safe.parent)
        os.symlink(rel_target, dest_safe)
        print(f"  [LINKFILE] {lf['dest']} -> {rel_target}")

    for cf in copyfiles:
        src_abs = ensure_src_within_project(proj_root, cf["src"])
        if not src_abs.is_file():
            raise RuntimeError(f"Missing copyfile source after checkout: {src_abs}")
        dest_safe = ensure_within_workspace(ws_resolved, cf["dest"])
        dest_safe.parent.mkdir(parents=True, exist_ok=True)
        ensure_within_workspace(ws_resolved, dest_safe.parent.resolve() / dest_safe.name)
        # Never follow a pre-existing leaf symlink when copying (prevents outside-workspace overwrite)
        if dest_safe.is_symlink():
            dest_safe.unlink()
        elif dest_safe.is_dir():
            shutil.rmtree(dest_safe)
        shutil.copy2(src_abs, dest_safe)
        print(f"  [COPYFILE] {cf['src']} -> {cf['dest']}")


def fetch_direct_sha_project(workspace: Path, spec: dict) -> None:
    ws_resolved = workspace.resolve()
    dest_dir = ensure_within_workspace(ws_resolved, spec["path"])
    print(
        f"=== Direct SHA fetch for {spec['path']} ({spec['name']} @ {spec['revision'][:12]}) "
        f"[upstream {spec['missing_upstream']} renamed/deleted on remote] ==="
    )
    for attempt in range(1, 4):
        if dest_dir.exists() or dest_dir.is_symlink():
            shutil.rmtree(dest_dir) if dest_dir.is_dir() and not dest_dir.is_symlink() else dest_dir.unlink()
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.run(["git", "-C", str(dest_dir), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(dest_dir), "remote", "add", "origin", spec["url"]], check=True)
            # Use --depth=1 WITHOUT --filter=blob:none so all blobs of this exact
            # commit are materialized locally (zero promisor-remote risk inside Bazel sandbox).
            subprocess.run(
                ["git", "-C", str(dest_dir), "fetch", "--depth=1", "--no-tags", "origin", spec["revision"]],
                check=True,
            )
            subprocess.run(["git", "-C", str(dest_dir), "checkout", "-q", "FETCH_HEAD"], check=True)
            actual = subprocess.check_output(
                ["git", "-C", str(dest_dir), "rev-parse", "HEAD"], text=True
            ).strip().lower()
            if actual != spec["revision"]:
                raise RuntimeError(
                    f"SHA mismatch for {spec['path']}: expected={spec['revision']}, actual={actual}"
                )
            print(f"  [OK] {spec['path']} HEAD verified: {actual}")
            break
        except Exception as exc:
            if attempt == 3:
                raise RuntimeError(f"Direct SHA fetch failed for {spec['path']} after 3 attempts: {exc}") from exc
            print(f"  WARN: Direct fetch attempt {attempt} failed ({exc}); retrying in 15s...", file=sys.stderr)
            time.sleep(15)

    apply_link_and_copy_files(workspace, spec["path"], spec["linkfiles"], spec["copyfiles"])


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <kernel_pixel_dir>", file=sys.stderr)
        return 1

    workspace = Path(sys.argv[1]).resolve()
    manifest_path = workspace / "aosp_manifest.xml"
    if not manifest_path.is_file():
        raise SystemExit(f"ERROR: Missing manifest at {manifest_path}")

    manifest_xml = manifest_path.read_text(encoding="utf-8")
    sanitized_xml, direct_projects = partition_manifest(manifest_xml)

    if direct_projects:
        print(
            f"Detected {len(direct_projects)} GrapheneOS project(s) with renamed/deleted upstream branch; "
            "switching those to verified direct 40-char SHA fetch:"
        )
        for spec in direct_projects:
            print(f"  - {spec['path']} ({spec['name']} @ {spec['revision']}, missing {spec['missing_upstream']})")
    else:
        print("All GrapheneOS upstream branches present; using standard repo sync for all projects.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="sanitized_manifest_"))
    try:
        sanitized_path = tmp_dir / "aosp_manifest.xml"
        sanitized_path.write_text(sanitized_xml, encoding="utf-8")

        subprocess.run(
            [
                "repo", "init",
                "--standalone-manifest",
                "-u", f"file://{sanitized_path}",
                "--groups=dependencies",
                "--partial-clone",
            ],
            cwd=str(workspace),
            check=True,
        )

        for attempt in range(1, 4):
            print(f"=== repo sync attempt {attempt} (-j4) ===")
            res = subprocess.run(
                ["repo", "sync", "-j4", "--current-branch", "--no-tags", "--force-sync", "--no-clone-bundle"],
                cwd=str(workspace),
            )
            if res.returncode == 0:
                break
            if attempt == 3:
                raise SystemExit("ERROR: repo sync failed after 3 attempts")
            time.sleep(30)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    for spec in direct_projects:
        fetch_direct_sha_project(workspace, spec)

    for req_dir in ("common", "build/kernel"):
        p = workspace / req_dir
        if not p.is_dir():
            raise SystemExit(f"ERROR: Expected synced directory missing: {p}")
        head = subprocess.check_output(["git", "-C", str(p), "rev-parse", "HEAD"], text=True).strip()
        print(f"{req_dir} HEAD: {head}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
