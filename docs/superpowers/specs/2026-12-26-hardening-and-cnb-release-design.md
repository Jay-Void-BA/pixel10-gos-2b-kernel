# Pixel 10 (`muzel`) Hardening, Linux 6.18.70 Adaptation & CNB Direct Release Design

**Date:** 2026-12-26
**Status:** Approved (`a+1`)
**Baseline:** `main` fast-forwarded to `origin/exp/cnb-16c-direct-artifacts` (`34ff519`)

## Intent & Why

Upstream audit on 2026-12-26 confirmed that neither GrapheneOS (`frankel-stable = 2026121600`) nor `tiann/KernelSU` (`v3.3.2` / `fdd2012b` / `KSU_VERSION=32767`) has a new official release. However, inspecting the upcoming GrapheneOS kernel branch (`17-qpr2-muzel` / Linux `6.18.70`), the unmerged CNB direct-publish branch (`exp/cnb-16c-direct-artifacts`), Android 17 QPR2 `avbroot` requirements, and recent CI failures exposed four concrete soft-brick, compatibility, and reliability risks that must be fixed before running CNB validation and publishing.

## Goals, Non-Goals & Anti-Goals

- **Goals:**
  1. Keep GrapheneOS pinned to official Stable (`2026121600`) and `tiann/KernelSU` pinned to official Release `v3.3.2` (`fdd2012b811825045f757d6dc502707558f140f7`, `KSU_VERSION=32767`).
  2. Merge `exp/cnb-16c-direct-artifacts` into `main` and eliminate the CNB Phase-1 Release tag-collision / split-brain risk in `scripts/cnb_publish_release.py`.
  3. Adapt `scripts/integrate_ksu.sh` Step 5b so `common/Makefile` patching works cleanly on both Linux `6.18.67` and upcoming Linux `6.18.70` (`scripts: scripts_unifdef`).
  4. Harden offline Phase 2 signing (`scripts/offline_patch_ota.sh` + `scripts/verify_phase2_parity.py`) for Android 17 QPR2 (`avbroot >= 3.41.0` floor and `DynamicPartitionMetadata.block_devices` parity).
  5. Eliminate concurrent ref-lock push failures in `.github/workflows/sync-to-cnb.yml`.
  6. Verify all lint, unit tests, CNB 16C `kernel-x86` build + CNB Phase-1 Release, and GitHub Actions SLSA Release.
- **Non-Goals:**
  - Do not track untagged `tiann/KernelSU` `main` (`32777`) or unreleased GrapheneOS `17-qpr2-muzel` kernels.
  - Do not alter any private-key boundary (`avb.key` / `ota.key` remain strictly offline; `signing_key.pem` stays ephemeral and shredded).
- **Anti-Goals:**
  - Never allow mixed `RANDSTRUCT` / ephemeral-key assets inside a single CNB Release.
  - Never weaken any fail-closed ARB (`avbroot#598`), AVB flag/rollback, or 36-partition `payload.bin` parity check.

## Constraints

- Zero private keys or personal local paths in repository, Docker image, or Release assets.
- All third-party GitHub Actions pinned to 40-char Commit SHAs.
- `.cnb.yml` Gate 1 unchanged (`api_trigger_*` / `web_trigger_*` only, 2 `stage-*` stages per pipeline, 3 x86 stage scripts identical, zero Huawei mirrors).
- All shell scripts must pass `bash -n` and `shellcheck -x`.
- All Python scripts must use standard library only and pass `py_compile` + `unittest`.

## Approaches Considered

1. **Option A + Option 1 (Selected):** Keep KernelSU on audited official Release `v3.3.2` (`32767`), fast-forward `main` to `exp/cnb-16c-direct-artifacts`, fix all four risks (CNB Release tag uniqueness + pre-upload cert/image binding, Linux 6.18.70 `Makefile` block anchor, `avbroot >= 3.41.0` + `block_devices` parity, `sync-to-cnb.yml` push retry), verify on CNB (`lint-arm64` + 16C `kernel-x86` CNB Release), and publish the updated SLSA GitHub Release (`build-muzel-ksu.yml`, since `integrate_ksu.sh` changes `scripts_sha8`).
2. **Option B (Rejected):** Bump KernelSU to untagged `main` (`a142d896` / `32777`). Violates audited-release pin policy; no signed `v3.3.3` Manager APK exists yet; open kernel PRs `#4127`/`#4128` remain unmerged.
3. **Option 2 / Option 3 (Rejected):** Stay on old 64C validation-only `main` or skip kernel rebuild. Leaves CNB direct-release work unmerged and leaves the guaranteed Linux 6.18.70 anchor breakage unfixed.

## Key Design Decisions

1. **CNB Release Split-Brain Elimination (`scripts/cnb_publish_release.py`, `docs/CNB_DIRECT_RELEASE.md`):**
   - Change `derive_tag(build_info)` to `cnb-phase1-{kernel_pixel_tag}-ksu{ksu_version}-{kp_sha8}-{cert_sha8}` (requiring 10-digit `kernel_pixel_tag`, integer `ksu_version >= 30000`, 40-hex `kernel_pixel_sha`, and 64-hex `signing_cert_sha256`).
   - Because every Kleaf build generates a unique ephemeral RSA-4096 certificate (`signing_cert_sha256`) and random `RANDSTRUCT` seed, distinct builds never collide on the same CNB Release tag, while retrying the exact same artifact directory remains idempotent.
   - Cross-check in `verify_artifacts()` that `BUILD_INFO.txt`'s `signing_cert_sha256` equals `sha256(signing_key.x509)` and (when present) `ci_image_lz4_sha256` equals `sha256(Image.lz4)` before any network call.
   - Keep `SHA256SUMS.txt` uploaded last in `WHITELIST` order.
2. **Linux 6.18.70 `common/Makefile` Adaptation (`scripts/integrate_ksu.sh`):**
   - Replace the exact 3-line string anchor in Step 5b with a fail-closed single-match regex matching `^ifdef CONFIG_HEADERS_INSTALL\n` through its non-nested `^endif$` containing `prepare: headers`.
3. **Android 17 QPR2 Phase 2 Hardening (`scripts/offline_patch_ota.sh`, `scripts/verify_phase2_parity.py`):**
   - Enforce `avbroot --version >= 3.41.0` in `offline_patch_ota.sh` (right after tool lookup, after CLI ARB/official-pin gates).
   - Parse `DynamicPartitionMetadata` field 9 (`repeated SuperBlockDevice block_devices`) in `verify_phase2_parity.py` (`name=1`, `size=2`) and fail closed in `audit_payload_manifest_pair()` if `block_devices` differs between official and signed OTAs.
4. **Concurrent CNB Mirror Push Resilience (`.github/workflows/sync-to-cnb.yml`):**
   - Wrap branch and tag `git push --force -o ci.skip` calls in a bounded 4-attempt retry helper with exponential backoff (`3s`, `6s`, `12s`) and per-attempt `timeout 180s` to absorb ref-lock races with `cnb-first-dispatch.yml`.

## What's Left to the Builder

- Split independent file changes across `agy` and `dsh` via the room task list, test with TDD, run peer review, push to GitHub, and delegate CNB `lint-arm64` + 16C `kernel-x86` + Release verification to `dsh`.
