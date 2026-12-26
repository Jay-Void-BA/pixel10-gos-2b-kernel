# Pixel 10 (`muzel`) Hardening, Linux 6.18.70 Adaptation & CNB Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate the CNB Release split-brain risk, adapt `integrate_ksu.sh` for Linux 6.18.70, harden Phase 2 for Android 17 QPR2 (`avbroot >= 3.41.0` & `block_devices` parity), and fix the `sync-to-cnb.yml` concurrent push race, then verify on CNB and publish.

**Architecture:** Four self-contained hardening edits touching disjoint files (`scripts/cnb_publish_release.py` + `docs/CNB_DIRECT_RELEASE.md`, `scripts/integrate_ksu.sh`, `scripts/offline_patch_ota.sh` + `scripts/verify_phase2_parity.py`, and `.github/workflows/sync-to-cnb.yml`), followed by consolidated regression tests in `tests/test_ci_scripts.py`, peer review, push to `main`, and CNB cloud-native test + Release execution delegated to `dsh`.

**Tech Stack:** Bash (`shellcheck -x`), Python 3 stdlib (`unittest`, `re`, `hashlib`, `urllib`), GitHub Actions, CNB Cloud Native Build (`.cnb.yml`).

**Spec:** `docs/superpowers/specs/2026-12-26-hardening-and-cnb-release-design.md`

## Global Constraints

- Keep `DEFAULT_KSU_SHA = "fdd2012b811825045f757d6dc502707558f140f7"` (`v3.3.2`) and `DEFAULT_KSU_VERSION = "32767"`.
- Zero private keys or personal local home-directory paths in any tracked file.
- All third-party GitHub Actions pinned to 40-char Commit SHAs; `.cnb.yml` Gate 1 and 3-way x86 script parity preserved.
- All modified `.sh` files must pass `bash -n` and `shellcheck -x`; all `.py` files must pass `python3 -m py_compile` and `python3 -m unittest discover -s tests -v`.
- Do not break existing `TestOfflinePatchOtaGuards` negative CLI tests (`--avbroot /usr/bin/true` must still fail at CLI ARB/pin gates BEFORE `avbroot --version` is invoked).

## Review Focus

1. `cnb_publish_release.py` receiving a `BUILD_INFO.txt` whose `signing_cert_sha256` does not match `signing_key.x509` (or `ci_image_lz4_sha256` != `Image.lz4`) must fail closed before any network call.
2. `cnb_publish_release.py` receiving two builds of the same `kernel_pixel_tag` with different `ksu_version` or different `signing_cert_sha256` must emit distinct tags (zero split-brain reuse).
3. `integrate_ksu.sh` Step 5b encountering a nested `ifdef` inside `CONFIG_HEADERS_INSTALL` or missing `prepare: headers` must fail closed instead of mis-patching `common/Makefile`.
4. `offline_patch_ota.sh` encountering `avbroot 3.40.0`, `avbroot 3.9.0`, or unparseable `--version` output must fail closed with an actionable upgrade error, while `avbroot 3.41.0` and `avbroot 3.41.1-rc1` pass.
5. `verify_phase2_parity.py` parsing a `payload.bin` with `DynamicPartitionMetadata.block_devices` (field 9) must reject drifted device sizes/names and duplicate device entries, while remaining compatible with OTAs lacking field 9.

---

### Task 1: Eliminate CNB Release Tag Collision & Split-Brain Risk

**Files:**
- Modify: `scripts/cnb_publish_release.py`
- Modify: `docs/CNB_DIRECT_RELEASE.md`
- Test: `tests/test_ci_scripts.py` (added in Task 5 or alongside if sole writer)

**Interfaces:**
- Produces:
  - `cnb_publish_release.derive_tag(build_info: dict) -> str` returning `cnb-phase1-{kernel_pixel_tag}-ksu{ksu_version}-{kp_sha8}-{cert_sha8}`
  - `cnb_publish_release.verify_artifacts(directory: str) -> list[tuple[str, int, str]]` asserting `BUILD_INFO.txt` `signing_cert_sha256 == sha256(signing_key.x509)` and (if present) `ci_image_lz4_sha256 == sha256(Image.lz4)`

- [ ] **Step 1: Update `derive_tag(build_info)` in `scripts/cnb_publish_release.py`**

Validate:
- `kernel_pixel_tag`: exact 10 digits (`^[0-9]{10}$`)
- `ksu_version`: ASCII digits (`^[0-9]+$`) and `int(ksu_version) >= 30000`
- `kernel_pixel_sha`: 40 lowercase hex (`^[0-9a-f]{40}$`)
- `signing_cert_sha256`: 64 lowercase hex (`^[0-9a-f]{64}$`)
- Still validate `kernel_release` (non-empty, no `..`, `TAG_SAFE_RE`, `len <= 60`) for safe Release title/notes hygiene.
Return `f"cnb-phase1-{kp_tag}-ksu{ksu_ver}-{kp_sha[:8]}-{cert_sha[:8]}"` (assert `len(tag) <= 100` and `TAG_SAFE_RE.match(tag)`).

- [ ] **Step 2: Harden `verify_artifacts(directory)` in `scripts/cnb_publish_release.py`**

After validating all 11 whitelist files and `SHA256SUMS.txt`, parse `BUILD_INFO.txt` and fail closed if:
- `signing_cert_sha256` is missing, malformed, or `!= digest_by_name["signing_key.x509"]`
- `ci_image_lz4_sha256` is present in `BUILD_INFO.txt` and malformed or `!= digest_by_name["Image.lz4"]`

- [ ] **Step 3: Update tag format documentation in `docs/CNB_DIRECT_RELEASE.md`**

Replace `cnb-phase1-<kernel_release>-<kernel_pixel_sha8>` with `cnb-phase1-<kernel_pixel_tag>-ksu<ksu_version>-<kernel_pixel_sha8>-<signing_cert_sha8>` and document that per-build `signing_cert_sha256` binding eliminates `RANDSTRUCT` / ephemeral-key split-brain collisions.

- [ ] **Step 4: Syntax-check `scripts/cnb_publish_release.py`**

Run: `python3 -m py_compile scripts/cnb_publish_release.py`
Expected: exit 0.

---

### Task 2: Adapt `scripts/integrate_ksu.sh` Step 5b for Linux 6.18.70 `common/Makefile`

**Files:**
- Modify: `scripts/integrate_ksu.sh`

**Interfaces:**
- Consumes: `common/Makefile` containing `ifdef CONFIG_HEADERS_INSTALL` ... `prepare: headers` ... `endif` (with optional extra rules like `scripts: scripts_unifdef`)
- Produces: Idempotent `ksu_selinux_headers:` block appended immediately after the matched `CONFIG_HEADERS_INSTALL` block.

- [ ] **Step 1: Replace the 3-line hardcoded anchor in `scripts/integrate_ksu.sh` Step 5b**

Use `re.compile(r"(?m)^ifdef CONFIG_HEADERS_INSTALL\n(?:(?!^if|^endif\b)[^\n]*\n)*?prepare: headers\n(?:(?!^if|^endif\b)[^\n]*\n)*?^endif$")` and require `len(matches) == 1` (fail closed if 0 or >1). Append the existing `ifdef CONFIG_KSU` / `ksu_selinux_headers:` block directly after `m.group(0)`.

- [ ] **Step 2: Verify shell syntax**

Run: `bash -n scripts/integrate_ksu.sh`
Expected: exit 0.

---

### Task 3: Harden Phase 2 (`avbroot >= 3.41.0` Floor & 17 QPR2 `block_devices` Parity)

**Files:**
- Modify: `scripts/offline_patch_ota.sh`
- Modify: `scripts/verify_phase2_parity.py`

**Interfaces:**
- Consumes: `avbroot --version` output; Android OTA `payload.bin` protobuf `DeltaArchiveManifest` field 15 (`DynamicPartitionMetadata`), subfield 9 (`SuperBlockDevice`: `name=1`, `size=2`).
- Produces:
  - `MIN_AVBROOT_VERSION="3.41.0"` enforcement in `scripts/offline_patch_ota.sh` (runs right after `for tool in ...` check, after CLI ARB/official-pin checks).
  - `verify_phase2_parity.parse_ota_payload_manifest(ota_zip_path)` includes `"block_devices": dict[str, int]`.
  - `verify_phase2_parity.audit_payload_manifest_pair(orig_m, signed_m, ...)` fails closed if `signed_m.get("block_devices", {}) != orig_m.get("block_devices", {})`.

- [ ] **Step 1: Add `avbroot >= 3.41.0` check to `scripts/offline_patch_ota.sh`**

Right after the `for tool in "${AVBROOT_BIN}" ...` loop, run `"${AVBROOT_BIN}" --version` and validate via `python3` that the extracted `X.Y.Z` version tuple is `>= (3, 41, 0)`. Fail closed with a clear message mentioning Android 17 QPR2 (`SuperBlockDevice`, 8 MiB chunk size, zstd VAB CoW).

- [ ] **Step 2: Parse & audit `SuperBlockDevice` (`block_devices`) in `scripts/verify_phase2_parity.py`**

In `parse_ota_payload_manifest()`, under `elif fno == 15 and wt == 2:`, handle `elif gf == 9 and gwt == 2:` extracting `name` (field 1, wire type 2) and `size` (field 2, wire type 0). Fail closed on missing name/size or duplicate device names. Return `"block_devices": block_devices`.
In `audit_payload_manifest_pair()`, compare `signed_m.get("block_devices", {})` with `orig_m.get("block_devices", {})` and raise `RuntimeError` on mismatch.

- [ ] **Step 3: Syntax-check both files**

Run: `bash -n scripts/offline_patch_ota.sh && python3 -m py_compile scripts/verify_phase2_parity.py`
Expected: exit 0.

---

### Task 4: Fix Concurrent CNB Push Race in `.github/workflows/sync-to-cnb.yml`

**Files:**
- Modify: `.github/workflows/sync-to-cnb.yml`

**Interfaces:**
- Produces: `push_with_retry()` shell helper in `Push branches and tags to CNB` step (4 attempts, `timeout 180s`, sleep `3s`, `6s`, `12s` between retries; preserves `--force -o ci.skip` and zero token logging).

- [ ] **Step 1: Add bounded retry helper around branch and tag pushes in `.github/workflows/sync-to-cnb.yml`**

Keep `GIT_ASKPASS` temp script, `umask`/permissions, `trap`, `--force -o ci.skip`, and action 40-char SHA pin intact.

- [ ] **Step 2: Verify YAML & embedded shell structure**

Run: `python3 -c 'import pathlib; t = pathlib.Path(".github/workflows/sync-to-cnb.yml").read_text(); assert "-o ci.skip" in t and "push_with_retry" in t'`
Expected: exit 0.

---

### Task 5: Add Comprehensive Unit Tests, Run Full Checks & Peer Review

**Files:**
- Modify: `tests/test_ci_scripts.py`

**Interfaces:**
- Tests all 5 Review Focus items plus updated `TestCnbPublishReleaseBehavior` fixtures (`signing_cert_sha256` & `ci_image_lz4_sha256` matching real `BUILD_INFO.txt`).

- [ ] **Step 1: Add regression tests to `tests/test_ci_scripts.py`**
  - Update `TestCnbPublishReleaseBehavior._fixture()` to write real `signing_cert_sha256` & `ci_image_lz4_sha256` into `BUILD_INFO.txt`, and update `test_dry_run_success` expected tag format.
  - Add tests for:
    - `derive_tag` uniqueness across `ksu_version` and `signing_cert_sha256` changes (zero split-brain) and fail-closed on missing/invalid `kernel_pixel_tag`/`ksu_version`/`signing_cert_sha256`.
    - `verify_artifacts` failing closed when `BUILD_INFO.txt`'s `signing_cert_sha256` or `ci_image_lz4_sha256` mismatches the actual file digests.
    - `integrate_ksu.sh` Step 5b Python snippet succeeding on BOTH Linux 6.18.67 (`prepare: headers\nendif`) and Linux 6.18.70 (`prepare: headers\nscripts: scripts_unifdef\nendif`), and failing closed on nested `ifdef` or missing `prepare: headers`.
    - `offline_patch_ota.sh` rejecting fake `avbroot 3.40.0` / invalid output and accepting `avbroot 3.41.0` / `avbroot 3.41.1`.
    - `verify_phase2_parity.py` protobuf round-trip parsing `DynamicPartitionMetadata.block_devices` (field 9) and failing closed on drifted `block_devices` or duplicate entries.
    - `sync-to-cnb.yml` containing `push_with_retry`, `-o ci.skip`, and `timeout 180s`.

- [ ] **Step 2: Run local static & unit verification**

Run:
```bash
for f in scripts/*.sh .github/scripts/*.sh; do bash -n "$f"; done
python3 -m py_compile scripts/*.py tests/*.py
python3 -m unittest discover -s tests -v
```
Expected: all scripts syntax-clean; all non-`ssh-keygen` unit tests pass (exact count verified fresh).

- [ ] **Step 3: Commit cleanly and request peer review from `dsh`**

Commit changes with clear conventional commits and verify zero secrets/PII and all 40-char Action SHA pins.

---

### Task 6: Delegate CNB Cloud-Native Testing (`lint-arm64` + 16C `kernel-x86`) & Publishing to `dsh`

**Owner:** `dsh` (鸡鸣)

- [ ] **Step 1: Push verified `main` to GitHub (`origin`)**
- [ ] **Step 2: Verify `CNB-first Dispatch` (`lint-arm64`) and `Sync to CNB` both succeed on CNB (full 100% unit tests incl. `ssh-keygen`, `shellcheck -x`, `lz4`)**
- [ ] **Step 3: Trigger `cnb-first-dispatch.yml` (`mode=kernel-x86`) on `main` via `gh workflow run`, monitor until CNB 16C build + CNB Phase-1 Release (`cnb-phase1-2026121600-ksu32767-58719121-<cert_sha8>`) completes and workspace is stopped & deleted**
- [ ] **Step 4: Trigger `build-muzel-ksu.yml` on `main` (new `scripts_sha8` from `integrate_ksu.sh` update) and verify the SLSA-attested GitHub Release (`muzel-2026121600-ksu-32767-<new_scripts_sha8>`, 11/11 assets) publishes cleanly**
