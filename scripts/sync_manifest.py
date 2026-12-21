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
- Tri-state remote branch probe: distinguishes existing branch (`rc == 0` +
  non-empty stdout), renamed/deleted branch (`rc == 0` + empty stdout), and
  transient network error / timeout (retried 3x -> `"unknown"`, falling back to
  verified direct 40-char SHA fetch with hard `git rev-parse HEAD == revision`
  assertion instead of failing the whole build on a probe blip).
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
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
GRAPHENEOS_REMOTE = "grapheneos"
GIT_NONINTERACTIVE_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_ASKPASS": "/bin/false",
    "GIT_SSH_COMMAND": "ssh -o BatchMode=yes",
}
# Keep partial-clone prebuilt fetches resilient on slow links: do NOT inject
# aggressive GIT_HTTP_LOW_SPEED_LIMIT/TIME defaults. Timeouts are bounded by
# run_bounded() and repo sync retries instead.
GIT_LOW_SPEED_ENV_KEYS = ("GIT_HTTP_LOW_SPEED_LIMIT", "GIT_HTTP_LOW_SPEED_TIME")


class PermanentSyncError(RuntimeError):
    """Non-retryable sync integrity error (e.g., verified SHA mismatch)."""


# CNB kills any stage whose stdout stays silent for 10 minutes
# ("任务超过(10m0s)没有任何输出而被强制关闭", CNB #cnb-6u0-1kac2ndtf).
# Long repo sync / prebuilt fetches can legitimately stay quiet for >10 min,
# so run_bounded emits a periodic heartbeat line while waiting.
DEFAULT_HEARTBEAT_INTERVAL_SEC = 60.0
# Full partial-clone repo sync of GrapheneOS kernel_pixel prebuilts (clang,
# rust toolchain, build-tools, NDK) can exceed 900s on slow CI links. When
# attempt 1 was killed at 900s, repo had already created `.git` + HEAD, so
# attempt 2 skipped checkout and finished with an incomplete worktree
# (CNB #50787540211 / sn=cnb-nih-1kac4nq9t: prebuilts/clang/host/linux-x86/kleaf
# missing -> Bazel "is not a package" at minute 33).
REPO_SYNC_TIMEOUT_SEC = 2700


def run_bounded(
    cmd: list[str],
    *,
    timeout: int,
    cwd: str | None = None,
    capture_output: bool = False,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL_SEC,
) -> subprocess.CompletedProcess[str]:
    """Run subprocess in its own process group so timeout kills orphan children (e.g. git-remote-https).

    While the child runs, print a flushed heartbeat line every ``heartbeat_interval``
    seconds (if > 0) so CNB's 10-minute no-output watchdog never kills long quiet
    steps such as ``repo sync`` of large prebuilts.
    """
    env = os.environ.copy()
    for key in GIT_LOW_SPEED_ENV_KEYS:
        env.pop(key, None)
    env.update(GIT_NONINTERACTIVE_ENV)
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )
    pgid = proc.pid
    started = time.monotonic()
    deadline = started + timeout
    stdout = ""
    stderr = ""
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
            wait_for = remaining
            if heartbeat_interval and heartbeat_interval > 0:
                wait_for = min(remaining, heartbeat_interval)
            try:
                stdout, stderr = proc.communicate(timeout=wait_for)
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if deadline - now <= 0:
                    raise
                print(
                    f"[heartbeat] still running ({int(now - started)}s elapsed): {' '.join(cmd)}",
                    flush=True,
                )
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


def probe_remote_branch(repo_url: str, head_ref: str) -> str:
    """Probe whether `head_ref` exists on `repo_url`.

    Returns:
      - "exists":  rc == 0 and stdout non-empty
      - "absent":  rc == 0 and stdout empty (upstream branch renamed/deleted)
      - "unknown": transient network error or TimeoutExpired after 3 attempts
    """
    last_err = ""
    for attempt in range(1, 4):
        try:
            res = run_bounded(
                ["git", "ls-remote", "--heads", repo_url, head_ref],
                timeout=45,
                capture_output=True,
            )
        except subprocess.TimeoutExpired:
            last_err = f"timed out after 45s (attempt {attempt}/3)"
            print(f"  WARN: git ls-remote {repo_url} ({head_ref}) {last_err}", file=sys.stderr)
            if attempt < 3:
                time.sleep(attempt * 3)
            continue
        if res.returncode == 0:
            return "exists" if res.stdout.strip() else "absent"
        last_err = res.stderr.strip() or f"rc={res.returncode}"
        print(f"  WARN: git ls-remote {repo_url} ({head_ref}) failed (attempt {attempt}/3): {last_err}", file=sys.stderr)
        if attempt < 3:
            time.sleep(attempt * 3)
    print(
        f"  WARN: git ls-remote exhausted retries for {repo_url} ({head_ref}): {last_err}; "
        "treating branch state as unknown (will fall back to verified direct 40-char SHA fetch)",
        file=sys.stderr,
    )
    return "unknown"


def remote_branch_exists(repo_url: str, head_ref: str) -> bool:
    """Compatibility wrapper returning True if branch exists, False if absent; raises on unknown."""
    state = probe_remote_branch(repo_url, head_ref)
    if state == "unknown":
        raise RuntimeError(f"git ls-remote failed for {repo_url} ({head_ref})")
    return state == "exists"


def extract_expected_revisions(manifest_xml: str, required_group: str = "dependencies") -> dict[str, str]:
    """Return {path: 40-char revision} for all projects in required_group with pinned SHA revisions."""
    root = ET.fromstring(manifest_xml)
    expected: dict[str, str] = {}
    for proj in root.findall("project"):
        if not project_in_group(proj, required_group):
            continue
        rev = proj.attrib.get("revision", "").strip().lower()
        name = proj.attrib.get("name", "").strip()
        path = proj.attrib.get("path", name).strip()
        if path and SHA_RE.match(rev):
            expected[path] = rev
    return expected


def partition_manifest(
    manifest_xml: str,
    branch_checker=probe_remote_branch,
    required_group: str = "dependencies",
) -> tuple[str, list[dict]]:
    """Return (sanitized_manifest_xml, direct_sha_projects).

    Any `remote="grapheneos"` project in `required_group` with a 40-char SHA
    `revision` whose `upstream` branch is absent OR cannot be probed ("unknown")
    is moved to `direct_sha_projects` (verified direct SHA fetch with hard
    `git rev-parse HEAD == revision` assertion, preserving all `<linkfile>` and
    `<copyfile>` children) and removed from `sanitized_manifest_xml`.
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

        probe_result = branch_checker(repo_url, head_ref)
        if probe_result is True or probe_result == "exists":
            continue
        probe_reason = "absent" if probe_result in (False, "absent") else str(probe_result)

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
            "probe_reason": probe_reason,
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


def repair_incomplete_worktrees(workspace: Path, expected_revisions: dict[str, str]) -> list[str]:
    """Force a clean checkout for any repo project whose worktree is incomplete.

    After a repo sync is killed mid-checkout (e.g. run_bounded timeout SIGKILL
    of the whole process group), repo may leave `.git` and HEAD at the pinned
    revision while files are still missing. A subsequent `repo sync` sees the
    matching HEAD and skips read-tree, so it reports success even though the
    worktree is incomplete. For every expected project with a git worktree,
    compare tracked paths (`git ls-files`) with files present on disk and, when
    any are missing, run `git reset --hard HEAD` + restore linkfiles/copyfiles.
    """
    ws_resolved = workspace.resolve()
    repaired: list[str] = []
    for rel_path, rev in expected_revisions.items():
        proj = ensure_within_workspace(ws_resolved, rel_path)
        if not (proj / ".git").exists():
            continue
        ls_res = run_bounded(["git", "-C", str(proj), "ls-files", "-z"], timeout=120, capture_output=True)
        if ls_res.returncode != 0:
            continue
        tracked = [p for p in ls_res.stdout.split("\0") if p]
        missing = [p for p in tracked if not (proj / p).exists() and not (proj / p).is_symlink()]
        if not missing:
            continue
        print(
            f"  WARN: {rel_path} worktree incomplete after repo sync "
            f"(missing {len(missing)} tracked path(s), e.g. {missing[0]}); forcing clean checkout",
            file=sys.stderr,
        )
        head_res = run_bounded(["git", "-C", str(proj), "rev-parse", "HEAD"], timeout=60, capture_output=True)
        if head_res.returncode != 0:
            raise RuntimeError(f"git rev-parse HEAD failed for incomplete worktree {rel_path}")
        actual = head_res.stdout.strip().lower()
        if actual != rev:
            raise RuntimeError(
                f"Incomplete worktree {rel_path} HEAD mismatch: expected={rev}, actual={actual}"
            )
        reset_res = run_bounded(["git", "-C", str(proj), "reset", "--hard", "HEAD"], timeout=1200)
        if reset_res.returncode != 0:
            raise RuntimeError(f"git reset --hard failed for incomplete worktree {rel_path}")
        still_missing = [
            p for p in tracked if not (proj / p).exists() and not (proj / p).is_symlink()
        ]
        if still_missing:
            raise RuntimeError(
                f"Worktree repair for {rel_path} left {len(still_missing)} missing path(s): {still_missing[0]}"
            )
        repaired.append(rel_path)
    return repaired


def fetch_direct_sha_project(workspace: Path, spec: dict) -> None:
    ws_resolved = workspace.resolve()
    dest_dir = ensure_within_workspace(ws_resolved, spec["path"])
    reason = spec.get("probe_reason", "absent")
    reason_desc = (
        f"upstream {spec['missing_upstream']} renamed/deleted on remote"
        if reason == "absent"
        else f"upstream {spec['missing_upstream']} probe {reason}; direct verified SHA fallback"
    )
    print(
        f"=== Direct SHA fetch for {spec['path']} ({spec['name']} @ {spec['revision'][:12]}) "
        f"[{reason_desc}] ==="
    )
    for attempt in range(1, 4):
        if dest_dir.exists() or dest_dir.is_symlink():
            shutil.rmtree(dest_dir) if dest_dir.is_dir() and not dest_dir.is_symlink() else dest_dir.unlink()
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            for cmd, tmo in (
                (["git", "-C", str(dest_dir), "init", "-q"], 60),
                (["git", "-C", str(dest_dir), "remote", "add", "origin", spec["url"]], 60),
                # Use --depth=1 WITHOUT --filter=blob:none so all blobs of this exact
                # commit are materialized locally (zero promisor-remote risk inside Bazel sandbox).
                (["git", "-C", str(dest_dir), "fetch", "--depth=1", "--no-tags", "origin", spec["revision"]], 300),
                (["git", "-C", str(dest_dir), "checkout", "-q", "FETCH_HEAD"], 120),
            ):
                res = run_bounded(cmd, timeout=tmo)
                if res.returncode != 0:
                    raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(cmd)}")
            rev_res = run_bounded(["git", "-C", str(dest_dir), "rev-parse", "HEAD"], timeout=60, capture_output=True)
            if rev_res.returncode != 0:
                raise RuntimeError(f"git rev-parse HEAD failed (rc={rev_res.returncode})")
            actual = rev_res.stdout.strip().lower()
            if actual != spec["revision"]:
                raise PermanentSyncError(
                    f"SHA mismatch for {spec['path']}: expected={spec['revision']}, actual={actual}"
                )
            print(f"  [OK] {spec['path']} HEAD verified: {actual}")
            break
        except PermanentSyncError:
            raise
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
    expected_revisions = extract_expected_revisions(manifest_xml)
    sanitized_xml, direct_projects = partition_manifest(manifest_xml)

    if direct_projects:
        print(
            f"Detected {len(direct_projects)} GrapheneOS project(s) needing direct 40-char SHA fetch:"
        )
        for spec in direct_projects:
            print(
                f"  - {spec['path']} ({spec['name']} @ {spec['revision']}, "
                f"upstream={spec['missing_upstream']}, reason={spec.get('probe_reason', 'absent')})"
            )
    else:
        print("All GrapheneOS upstream branches present; using standard repo sync for all projects.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="sanitized_manifest_"))
    try:
        sanitized_path = tmp_dir / "aosp_manifest.xml"
        sanitized_path.write_text(sanitized_xml, encoding="utf-8")

        for attempt in range(1, 4):
            print(f"=== repo init attempt {attempt} ===")
            try:
                init_res = run_bounded(
                    [
                        "repo", "init",
                        "--standalone-manifest",
                        "-u", f"file://{sanitized_path}",
                        "--groups=dependencies",
                        "--partial-clone",
                    ],
                    timeout=300,
                    cwd=str(workspace),
                )
                if init_res.returncode == 0:
                    break
                err_msg = f"rc={init_res.returncode}"
            except subprocess.TimeoutExpired:
                err_msg = "timed out after 300s"
            if attempt == 3:
                raise SystemExit(f"ERROR: repo init failed after 3 attempts ({err_msg})")
            print(f"  WARN: repo init attempt {attempt} failed ({err_msg}); retrying in 15s...", file=sys.stderr)
            time.sleep(15)

        for attempt in range(1, 4):
            print(f"=== repo sync attempt {attempt} (-j4) ===")
            try:
                res = run_bounded(
                    ["repo", "sync", "-j4", "--current-branch", "--no-tags", "--force-sync", "--no-clone-bundle"],
                    timeout=REPO_SYNC_TIMEOUT_SEC,
                    cwd=str(workspace),
                )
                if res.returncode == 0:
                    break
                err_msg = f"rc={res.returncode}"
            except subprocess.TimeoutExpired:
                err_msg = f"timed out after {REPO_SYNC_TIMEOUT_SEC}s"
            if attempt == 3:
                raise SystemExit(f"ERROR: repo sync failed after 3 attempts ({err_msg})")
            repo_meta = workspace / ".repo"
            if repo_meta.is_dir():
                for lk in repo_meta.rglob("*.lock"):
                    try:
                        lk.unlink(missing_ok=True)
                    except OSError:
                        pass
            print(f"  WARN: repo sync attempt {attempt} failed ({err_msg}); retrying in 30s...", file=sys.stderr)
            time.sleep(30)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    for spec in direct_projects:
        fetch_direct_sha_project(workspace, spec)

    repaired = repair_incomplete_worktrees(workspace, expected_revisions)
    if repaired:
        print(f"Repaired incomplete worktree(s): {', '.join(repaired)}")

    for req_dir in ("common", "build/kernel"):
        p = workspace / req_dir
        if not p.is_dir():
            raise SystemExit(f"ERROR: Expected synced directory missing: {p}")
        rev_res = run_bounded(["git", "-C", str(p), "rev-parse", "HEAD"], timeout=60, capture_output=True)
        if rev_res.returncode != 0:
            raise SystemExit(f"ERROR: git rev-parse HEAD failed for {p}")
        head = rev_res.stdout.strip().lower()
        want = expected_revisions.get(req_dir)
        if not want:
            raise SystemExit(
                f"ERROR: Missing expected 40-char revision for {req_dir} in aosp_manifest.xml (fail-closed)"
            )
        if head != want:
            raise SystemExit(
                f"ERROR: Synced {req_dir} HEAD mismatch! expected={want}, actual={head}"
            )
        print(f"{req_dir} HEAD verified: {head}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
