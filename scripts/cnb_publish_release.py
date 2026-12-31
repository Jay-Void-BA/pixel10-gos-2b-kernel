#!/usr/bin/env python3
"""Publish the 11 verified Phase-1 kernel artifacts to a CNB Release.

Runs ONLY after scripts/verify_and_package.sh + `sha256sum -c SHA256SUMS.txt` +
zero-private-key assertions have all passed. This module publishes the public
build outputs directly to a CNB Release via the CNB OpenAPI, so users can
download the Phase-1 kernel modules straight from CNB. Offline Phase-2 AVB/OTA
signing still happens locally with the offline private keys — those keys NEVER
leave the user machine and are NEVER read/uploaded here.

Security invariants (enforced before ANY network call):
  * Exact 11-asset whitelist; refuse any extra file / subdir / symlink.
  * Recompute SHA-256 of every asset and cross-check against SHA256SUMS.txt.
  * Refuse any private-key extension (.pem/.key/.pk8/.p12/.jks/.keystore) and
    sniff file heads for PEM "PRIVATE KEY" markers (defense in depth).
  * The CNB token travels only in the HTTP `Authorization` header sourced from
    the environment; never in argv, a temp file, a log line or the presigned PUT.

Idempotency & anti-split-brain: the release tag is derived deterministically from
BUILD_INFO.txt (`cnb-phase1-<kernel_pixel_tag>-ksu<ksu_version>-<kp_sha8>-<cert_sha8>`).
Because every Kleaf build generates a unique ephemeral RSA-4096 module-signing
certificate (`signing_cert_sha256`) and random `RANDSTRUCT` seed, distinct builds
never collide on the same CNB Release tag (eliminating mixed-key/mixed-seed
split-brain Releases), while retrying the exact same artifacts directory remains
idempotent. The tag namespace `cnb-phase1-*` never collides with the GitHub SLSA
authority (`build-muzel-ksu.yml`, `release_tag`).

Exit codes: 0 success/skip, non-zero on any gate or upload failure (fail-closed).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

# Exact, ordered Phase-1 whitelist; must match verify_and_package.sh SHA256SUMS.txt (10 entries) + SHA256SUMS.txt.
WHITELIST = (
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
)
PRIVATE_KEY_SUFFIXES = (".pem", ".key", ".pk8", ".p12", ".jks", ".keystore")
TAG_SAFE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
KP_TAG_RE = re.compile(r"^[0-9]{10}(?:-muzel)?$")
KSU_VER_RE = re.compile(r"^[0-9]+$")
# target_commitish: a 40-hex commit or a branch name. Reject leading '-', '..'
# traversal and any shell/JSON-unsafe char (defense in depth; value goes in a JSON
# body only, never argv/log).
COMMITISH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


def fail(msg: str):
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_build_info(path: str) -> dict:
    info = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if "=" in line and not line.lstrip().startswith("#"):
                key, _, value = line.partition("=")
                info[key.strip()] = value.strip()
    return info


def derive_tag(build_info: dict) -> str:
    """Derive a strict, injection-safe, per-build deterministic tag. Reject (never silently rewrite)."""
    release = build_info.get("kernel_release", "").strip()
    kp_tag = build_info.get("kernel_pixel_tag", "").strip()
    kp_sha = build_info.get("kernel_pixel_sha", "").strip().lower()
    ksu_ver = build_info.get("ksu_version", "").strip()
    cert_sha = build_info.get("signing_cert_sha256", "").strip().lower()
    if not release:
        fail("BUILD_INFO.txt 缺少 kernel_release，无法派生 Release tag")
    if ".." in release or not TAG_SAFE_RE.match(release) or len(release) > 60:
        fail(f"kernel_release 非法（含危险字符或过长），拒绝派生 tag：{release!r}")
    if not KP_TAG_RE.fullmatch(kp_tag):
        fail(f"BUILD_INFO.txt kernel_pixel_tag 非法（需 10 位数字或 <10位数字>-muzel）：{kp_tag!r}")
    if not re.match(r"^[0-9a-f]{40}$", kp_sha):
        fail(f"BUILD_INFO.txt kernel_pixel_sha 非法（需 40 位十六进制）：{kp_sha!r}")
    if not KSU_VER_RE.match(ksu_ver) or int(ksu_ver) < 30000:
        fail(f"BUILD_INFO.txt ksu_version 非法（需 >= 30000 的十进制整数）：{ksu_ver!r}")
    if not SHA256_RE.match(cert_sha):
        fail(f"BUILD_INFO.txt signing_cert_sha256 非法（需 64 位十六进制）：{cert_sha!r}")
    kp_sha8 = kp_sha[:8]
    cert_sha8 = cert_sha[:8]
    tag = f"cnb-phase1-{kp_tag}-ksu{ksu_ver}-{kp_sha8}-{cert_sha8}"
    if len(tag) > 100 or not TAG_SAFE_RE.match(tag):
        fail(f"派生 tag 非法：{tag!r}")
    return tag


def resolve_target_commitish() -> str:
    """Resolve the `target_commitish` mandated by the CNB Releases API.

    The CNB `POST /-/releases` endpoint fails closed with
    `HTTP 400 {"errcode":2000001,"errmsg":"target_commitish is required"}` when this
    field is absent. The API accepts a commit hash OR a branch name. Priority:
      1. RELEASE_TARGET_BRANCH     (branch name passed by the dispatch workflow; the
         sync step force-pushes & ls-remote-verifies this exact ref in CNB, so it is a
         guaranteed-existing ref — most compatible).
      2. RELEASE_TARGET_COMMITISH  (set by the .cnb.yml stage from `git -C /workspace
         rev-parse HEAD`, i.e. the exact commit being built; deterministic & offline).
      3. CNB_BRANCH               (CNB predefined branch env).
      4. CNB_COMMIT               (CNB predefined commit env).
    Reject anything that is not a plain commit hash / branch name (no leading '-', no
    '..' traversal, no shell/JSON-unsafe chars) so it is safe in the JSON body.
    """
    for key in ("RELEASE_TARGET_BRANCH", "RELEASE_TARGET_COMMITISH", "CNB_BRANCH", "CNB_COMMIT"):
        value = os.environ.get(key, "").strip()
        if not value:
            continue
        if value == "HEAD" or ".." in value or value.startswith("-") or not COMMITISH_RE.match(value):
            fail(f"{key} 值非法（拒绝路径穿越/注入），无法作为 target_commitish：{value!r}")
        return value
    fail(
        "缺少 target_commitish：需要 RELEASE_TARGET_BRANCH / RELEASE_TARGET_COMMITISH / "
        "CNB_BRANCH / CNB_COMMIT 之一（CNB Releases API 强制要求）"
    )
    return ""  # unreachable


def verify_artifacts(directory: str) -> list:
    """Run all pre-upload hard gates. Returns [(name, size, sha256)] in whitelist order."""
    if not os.path.isdir(directory):
        fail(f"产物目录不存在：{directory}")

    present = set()
    for entry in os.listdir(directory):
        full = os.path.join(directory, entry)
        if os.path.islink(full):
            fail(f"产物目录中出现符号链接（拒绝，防私钥绕过）：{entry}")
        if os.path.isdir(full):
            fail(f"产物目录中出现非预期子目录：{entry}")
        if not os.path.isfile(full):
            fail(f"产物目录中出现非普通文件：{entry}")
        if entry.lower().endswith(PRIVATE_KEY_SUFFIXES):
            fail(f"发现私钥扩展名文件，拒绝上传：{entry}")
        present.add(entry)

    missing = [n for n in WHITELIST if n not in present]
    extra = sorted(present - set(WHITELIST))
    if missing:
        fail(f"缺少必需产物：{missing}")
    if extra:
        fail(f"产物目录含白名单外文件，拒绝上传：{extra}")

    # Defense-in-depth: sniff file heads for PEM private-key markers.
    for name in present:
        with open(os.path.join(directory, name), "rb") as fh:
            head = fh.read(65536)
        if b"PRIVATE KEY-----" in head:
            fail(f"文件头疑似 PEM 私钥，拒绝上传：{name}")

    # SHA256SUMS.txt must describe exactly the 10 non-self assets with correct digests.
    sums_path = os.path.join(directory, "SHA256SUMS.txt")
    declared = {}
    with open(sums_path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line:
                continue
            if "\r" in line:
                fail(f"SHA256SUMS.txt 第 {lineno} 行含 CR")
            m = re.match(r"^([0-9a-f]{64}) [ *](.+)$", line)
            if not m:
                fail(f"SHA256SUMS.txt 第 {lineno} 行格式非法：{line!r}")
            digest, name = m.group(1), m.group(2)
            if name.startswith("/") or ".." in name.split("/"):
                fail(f"SHA256SUMS.txt 第 {lineno} 行含非法路径：{name!r}")
            if name in declared:
                fail(f"SHA256SUMS.txt 重复条目：{name}")
            declared[name] = digest

    expected_set = set(WHITELIST) - {"SHA256SUMS.txt"}
    declared_set = set(declared)
    if declared_set != expected_set:
        fail(
            "SHA256SUMS.txt 条目集合与白名单不一致："
            f"missing={sorted(expected_set - declared_set)} extra={sorted(declared_set - expected_set)}"
        )

    result = []
    for name in WHITELIST:
        path = os.path.join(directory, name)
        size = os.path.getsize(path)
        if size <= 0:
            fail(f"产物为空（拒绝上传空文件）：{name}")
        digest = sha256_file(path)
        if name != "SHA256SUMS.txt":
            if not SHA256_RE.match(declared.get(name, "")):
                fail(f"SHA256SUMS.txt 中 {name} 的摘要非法")
            if declared[name] != digest:
                fail(f"{name} 实际 SHA-256 与 SHA256SUMS.txt 不符（篡改或损坏）")
        result.append((name, size, digest))

    # Cross-check BUILD_INFO.txt cryptographic build anchors against actual staged files
    # so mixed-build / split-brain artifacts fail closed before any network call.
    digest_by_name = {name: digest for name, _size, digest in result}
    build_info = parse_build_info(os.path.join(directory, "BUILD_INFO.txt"))
    bi_cert_sha = build_info.get("signing_cert_sha256", "").strip().lower()
    if not SHA256_RE.match(bi_cert_sha):
        fail(f"BUILD_INFO.txt 缺少合法的 signing_cert_sha256（需 64 位十六进制）：{bi_cert_sha!r}")
    if bi_cert_sha != digest_by_name["signing_key.x509"]:
        fail("BUILD_INFO.txt signing_cert_sha256 与 signing_key.x509 实际摘要不一致（拒绝混拼产物）")
    if "ci_image_lz4_sha256" in build_info:
        bi_img_sha = build_info.get("ci_image_lz4_sha256", "").strip().lower()
        if not SHA256_RE.match(bi_img_sha):
            fail(f"BUILD_INFO.txt ci_image_lz4_sha256 非法：{bi_img_sha!r}")
        if bi_img_sha != digest_by_name["Image.lz4"]:
            fail("BUILD_INFO.txt ci_image_lz4_sha256 与 Image.lz4 实际摘要不一致（拒绝混拼产物）")

    return result


def release_body(build_info: dict) -> str:
    keys = (
        "kernel_release",
        "kernel_pixel_tag",
        "kernel_pixel_sha",
        "ksu_sha",
        "ksu_version",
        "official_image_lz4_sha256",
        "ci_image_lz4_sha256",
        "signing_cert_sha256",
        "flat_ko_count",
    )
    lines = [
        "## Pixel 10 (muzel) 6.18 + KernelSU LKM — Phase 1 编译验签产物（CNB 直出）",
        "",
        "> 本 Release 由 CNB 在 `verify_and_package.sh` + `sha256sum -c SHA256SUMS.txt` + 零私钥断言",
        "> 全部通过后自动发布。仅含 11 项公开内核/模块产物（无任何私钥）。",
        "> 离线 Phase 2 AVB/OTA 签名仍请在本地用离线私钥完成，私钥绝不上传。",
        "",
        "### 构建元数据",
        "```text",
    ]
    for k in keys:
        if k in build_info:
            lines.append(f"{k}={build_info[k]}")
    lines += [
        "```",
        "",
        "### 下载与离线签名",
        "",
        "从本 CNB Release 页面直接下载全部 11 个附件到本地目录（如 `./ci`），然后：",
        "",
        "```bash",
        "bash scripts/offline_patch_ota.sh --ci-dir ./ci --ota-in ota.zip \\",
        "  --key-avb avb.key --key-ota ota.key ...   # 私钥仅在本机使用，绝不上云",
        "```",
    ]
    return "\n".join(lines)


class CnbApi:
    def __init__(self, endpoint: str, repo: str, token: str):
        self.endpoint = endpoint.rstrip("/")
        self.repo = repo
        self.token = token  # memory only; never logged / never in argv / never to presigned host

    def _request(self, method: str, path: str, body=None):
        url = f"{self.endpoint}/{self.repo}{path}"
        headers = {"Accept": "application/vnd.cnb.api+json", "Authorization": f"Bearer {self.token}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace") if exc.fp else ""
            return exc.code, payload
        except urllib.error.URLError as exc:
            return 599, f"URLError: {getattr(exc, 'reason', exc)}"

    def get_release_by_tag(self, tag: str):
        status, payload = self._request("GET", f"/-/releases/tags/{tag}")
        if status == 404:
            return None
        if status != 200:
            fail(f"查询 Release 失败：HTTP {status}: {payload[:300]}")
        return json.loads(payload)

    def create_release(self, tag: str, name: str, body: str, target_commitish: str):
        form = {
            "tag_name": tag,
            "name": name,
            "body": body,
            "draft": False,
            "prerelease": False,
            # CNB Releases API mandates this; without it -> HTTP 400 errcode 2000001.
            "target_commitish": target_commitish,
        }
        status, payload = self._request("POST", "/-/releases", body=form)
        if status in (200, 201):
            return json.loads(payload)
        # Concurrent create race or precondition failure: re-GET to reuse the winner; else fail closed.
        existing = self.get_release_by_tag(tag)
        if existing is not None:
            print(f"[cnb-publish] 创建冲突，复用已存在 Release id={existing.get('id')}")
            return existing
        fail(f"创建 Release 失败：HTTP {status}: {payload[:300]}")

    def asset_upload_url(self, release_id: str, name: str, size: int):
        form = {"asset_name": name, "size": size, "overwrite": True}
        status, payload = self._request("POST", f"/-/releases/{release_id}/asset-upload-url", body=form)
        if status not in (200, 201):
            fail(f"获取上传地址失败（{name}）：HTTP {status}: {payload[:300]}")
        return json.loads(payload)

    def put_bytes(self, upload_url: str, data: bytes):
        # Presigned URL: NO Authorization header (would break signature & leak token to storage host).
        req = urllib.request.Request(
            upload_url, data=data, method="PUT",
            headers={"Content-Type": "application/octet-stream"},
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except urllib.error.URLError:
            return 599

    def _confirm_post(self, verify_url: str, with_auth: bool):
        headers = {"Accept": "application/vnd.cnb.api+json"}
        if with_auth:
            # The verify endpoint is the CNB control-plane "asset-upload-confirmation"
            # API on api.cnb.cool; it requires the bearer token. Without it the server
            # answers `HTTP 401 {"errcode":16,"errmsg":"... the user is not logged in."}`
            # (observed in CNB run 51021342244 / stage cnb-nsu-1kaeh019n).
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(verify_url, data=b"", method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except urllib.error.URLError:
            return 599

    def confirm(self, verify_url: str):
        # Split the two CNB URLs by trust domain:
        #   * upload_url  -> asset.cnb.cool (presigned object storage) -> PUT with NO auth
        #     (put_bytes), never carries the token;
        #   * verify_url  -> api.cnb.cool control plane -> POST that REQUIRES the bearer
        #     token. Attach the token ONLY when the verify host matches the configured
        #     CNB API host, so the token can never be leaked to a storage/third-party
        #     host even if the API returned an unexpected cross-origin verify_url.
        try:
            v = urlsplit(verify_url)
            e = urlsplit(self.endpoint)
            same_origin = (
                (v.scheme or "").lower() == "https"
                and (e.scheme or "").lower() == "https"
                and (v.hostname or "").lower() == (e.hostname or "").lower()
            )
        except ValueError:
            same_origin = False
        return self._confirm_post(verify_url, with_auth=same_origin)

    def delete_asset(self, release_id: str, asset_id: str) -> bool:
        status, _ = self._request("DELETE", f"/-/releases/{release_id}/assets/{asset_id}")
        return status in (200, 204)


def _asset_matches(asset: dict, size: int, digest: str) -> bool:
    if asset.get("size") != size:
        return False
    hash_algo = str(asset.get("hash_algo") or "").lower().replace("-", "")
    hash_value = str(asset.get("hash_value") or "").lower()
    if hash_algo in ("sha256", "sha256sum") and hash_value:
        return hash_value == digest
    # No comparable hash exposed: cannot prove equality -> force re-upload (fail-closed, never ship stale).
    return False


def main(argv: list) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <artifacts_dir>", file=sys.stderr)
        return 2
    directory = argv[1]
    dry_run = os.environ.get("CNB_PUBLISH_DRY_RUN", "0") == "1"

    assets = verify_artifacts(directory)
    build_info = parse_build_info(os.path.join(directory, "BUILD_INFO.txt"))
    tag = derive_tag(build_info)
    name = f"CNB Phase1 {build_info.get('kernel_release', tag)}"
    body = release_body(build_info)

    print(f"[cnb-publish] 本地硬门控通过：tag={tag} assets={len(assets)} dry_run={dry_run}")
    for asset_name, size, _digest in assets:
        print(f"[cnb-publish]   - {asset_name} ({size} bytes)")

    if dry_run:
        print("[cnb-publish] DRY-RUN：未发起任何网络请求。")
        return 0

    endpoint = os.environ.get("CNB_API_ENDPOINT", "").strip()
    token = os.environ.get("CNB_TOKEN", "").strip()
    repo = os.environ.get("CNB_REPO_SLUG", "").strip()
    if not endpoint or not token or not repo:
        # Not inside CNB (e.g. GitHub fallback): CNB Release publish is out of scope there.
        print("[cnb-publish] 缺少 CNB_API_ENDPOINT/CNB_TOKEN/CNB_REPO_SLUG，跳过 CNB Release 发布。")
        return 0

    api = CnbApi(endpoint, repo, token)
    release = api.get_release_by_tag(tag)
    if release is None:
        # Resolve lazily: an idempotent re-run that only reuses an existing Release
        # must not require target_commitish to be present.
        target_commitish = resolve_target_commitish()
        release = api.create_release(tag, name, body, target_commitish)
        print(f"[cnb-publish] 已创建 CNB Release tag={tag} id={release.get('id')} target_commitish={target_commitish}")
    else:
        print(f"[cnb-publish] 复用已存在 CNB Release tag={tag} id={release.get('id')}")

    release_id = release.get("id")
    if not release_id:
        fail("Release 响应缺少 id")
    existing = {a.get("name"): a for a in (release.get("assets") or [])}

    uploaded = 0
    for asset_name, size, digest in assets:
        if asset_name in existing and _asset_matches(existing[asset_name], size, digest):
            print(f"[cnb-publish] 跳过已存在且一致的附件：{asset_name}")
            continue
        info = api.asset_upload_url(release_id, asset_name, size)
        upload_url = info.get("upload_url")
        verify_url = info.get("verify_url")
        if not upload_url or not verify_url:
            fail(f"上传地址响应缺少 upload_url/verify_url（{asset_name}）")
        with open(os.path.join(directory, asset_name), "rb") as fh:
            data = fh.read()
        if len(data) != size:
            fail(f"文件在上传前大小变化（{asset_name}: {len(data)} != {size}）")
        put_status = api.put_bytes(upload_url, data)
        if put_status not in (200, 201, 204):
            fail(f"上传文件失败（{asset_name}）：HTTP {put_status}")
        confirm_status = api.confirm(verify_url)
        if confirm_status not in (200, 201, 204):
            fail(f"确认附件上传失败（{asset_name}）：HTTP {confirm_status}")
        uploaded += 1
        print(f"[cnb-publish] 已上传：{asset_name}")

    final = api.get_release_by_tag(tag)
    final_assets = final.get("assets") if isinstance(final, dict) else None
    if final_assets is None:
        # Spec only documents assets[] on the create response; if GET omits it we rely on per-asset confirm.
        print("[cnb-publish] 注意：GET Release 未返回 assets 列表，跳过最终枚举校验（逐附件 confirm 均已成功）。")
    else:
        by_name = {a.get("name"): a for a in final_assets}
        extras = [n for n in by_name if n not in WHITELIST]
        if extras:
            print(f"[cnb-publish] 发现白名单外附件，尝试删除以保持精确 11 项：{sorted(extras)}")
            for n in extras:
                aid = (by_name.get(n) or {}).get("id")
                if aid and api.delete_asset(release_id, aid):
                    print(f"[cnb-publish] 已删除多余附件：{n}")
            final = api.get_release_by_tag(tag)
            by_name = {a.get("name"): a for a in (final.get("assets") or [])}
            extras = [n for n in by_name if n not in WHITELIST]
            if extras:
                fail(f"发布后校验失败，Release 仍含白名单外附件：{sorted(extras)}")
        missing = [n for n in WHITELIST if n not in by_name]
        if missing:
            fail(f"发布后校验失败，Release 缺少附件：{missing}")
    print(f"[cnb-publish] 完成：tag={tag} 已发布 {len(WHITELIST)}/11 个附件（本次新上传 {uploaded}）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
