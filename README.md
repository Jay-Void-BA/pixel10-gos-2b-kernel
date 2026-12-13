# Pixel 10 (`frankel` / `muzel`) GrapheneOS Android 17 Kernel + KernelSU LKM CI

Reproducible GitHub Actions kernel builder for **Google Pixel 10 (`frankel` / Tensor G5 `muzel`, Linux 6.18 `-4k`)** running GrapheneOS Android 17 with upstream `tiann/KernelSU` compiled in-tree as a Loadable Kernel Module (`CONFIG_KSU=m`).

## Security & Supply-Chain Guarantees

- **Zero private keys in CI**: This repository and its workflows never store, accept, or access AVB (`avb.key`) or OTA (`ota.key`) signing keys. All `.ko` modules are signed with Kleaf's ephemeral per-build RSA-4096 key (discarded inside the runner); all `init_boot` patching and OTA/AVB re-signing happen offline via [`scripts/offline_patch_ota.sh`](scripts/offline_patch_ota.sh).
- **Cryptographic upstream & build verification**:
  - `GrapheneOS/kernel_pixel` tags are verified via **`git tag -v` SSH ECDSA P-521 / Ed25519 signature** against static official [`keys/grapheneos_allowed_signers`](keys/grapheneos_allowed_signers), plus exact 40-char Commit SHA matching.
  - `GrapheneOS/platform_manifest` (`device_google_laguna-kernels_6.18`, Pixel 10 `muzel`'s authoritative prebuilt kernel repo) prevents Alpha/Beta kernel contamination onto Stable releases, supports non-`00` hotfix tags (`YYYYMMDD01`), and fails closed on major kernel jumps (e.g. `6.18 → 6.19`).
  - `tiann/KernelSU` is pinned to an audited 40-char Commit SHA (never auto-tracking `main`), compiled with pinned Rust toolchain (`1.100.1` + `--locked`) and Android NDK r29/r28/r27 (never `--allow-multiple-definition` on PID 1 `ksuinit`).
  - All third-party GitHub Actions are pinned to 40-char Commit SHAs (enforced automatically by [`.github/workflows/ci-lint.yml`](.github/workflows/ci-lint.yml) and kept current by [`.github/dependabot.yml`](.github/dependabot.yml)).
  - Every flat `.ko` module (~407 modules) undergoes full **OpenSSL CMS PKCS#7 cryptographic verification** against `signing_key.x509` (asserted RSA-4096 + SHA-256), `Image.lz4` embedded certificate homogeneity (`count=1`), compiled `kernelsu.ko` version banner verification, unified single `RANDSTRUCT` `vermagic` seed verification, and `rust_binder.ko` presence checks.
  - All **11 published Release assets** receive **GitHub Artifact Build Provenance Attestations** (`actions/attest-build-provenance`), verifiable locally via `gh attestation verify` (enforced by `scripts/offline_patch_ota.sh --verify-attestation`).
- **Hardening preserved**: Enforces 24 GrapheneOS kernel security assertions (`CONFIG_KSU=m`, `# CONFIG_KSU_DEBUG is not set`, `CONFIG_KPROBES=y`, `CONFIG_MODULE_SIG_FORCE=y`, `CONFIG_MODULE_SIG_SHA256=y`, `CONFIG_MODULE_SIG_KEY_TYPE_RSA=y`, `CONFIG_RANDSTRUCT_FULL=y`, `CONFIG_CFI=y`, `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y`, `CONFIG_KASAN_HW_TAGS=y`, `CONFIG_ARM64_MTE=y`, `CONFIG_ARM64_PTR_AUTH=y`, `CONFIG_ARM64_PTR_AUTH_KERNEL=y`, `CONFIG_ARM64_BTI=y`, `CONFIG_ARM64_BTI_KERNEL=y`, `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`, `CONFIG_INIT_STACK_ALL_ZERO=y`, `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_FORTIFY_SOURCE=y`, `CONFIG_HARDENED_USERCOPY=y`, `CONFIG_HARDENED_USERCOPY_DEFAULT_ON=y`, `CONFIG_RUST=y`, `CONFIG_ANDROID_BINDER_IPC_RUST=m`, `CONFIG_LOCALVERSION="-4k"`), plus ARM64 MTE user-pointer tag preservation (`scripts/patch_ksu_mte.py`) and boot-time `--force-feature adb_root=0` in Phase 2.

## Default Pinned Baseline

| Component | Pin |
| :--- | :--- |
| Upstream Stable Tracking | `releases.grapheneos.org/overview.json` (`frankel.stable`) + `platform_manifest` (`device_google_laguna-kernels_6.18`) |
| `tiann/KernelSU` | `fdd2012b811825045f757d6dc502707558f140f7` (`v3.3.2`, `KSU_VERSION=32767`, UAPI v7) |
| Rust Toolchain (`ksuinit`) | `1.100.1` (`cargo +1.100.1 build --locked`) |
| Kleaf Build Entry (in `kernel_pixel`) | `./build_muzel.sh --notrim --nokmi_symbol_list_strict_mode --nokmi_symbol_list_violations_check` |

## Workflows & CI/CD Maintenance

1. **[`.github/workflows/build-muzel-ksu.yml`](.github/workflows/build-muzel-ksu.yml)** (Weekly Thursday 20:17 UTC / Friday 04:17 CST + manual `workflow_dispatch`):
   - `check-update` (`contents: read`): resolves `frankel-stable` via `platform_manifest`, handles userland-only updates and mid-week hotfixes without Alpha drift, deduplicates Releases by verifying `ksu_sha` in Release metadata, and hashes the explicit 6-script build allowlist (`scripts_sha8`, including `sync_manifest.py`).
   - `build-muzel-ksu` (`contents: read`): builds signed-LKM-safe `ksuinit-aarch64` (verifying `PT_LOAD` `0x4000` alignment & ELF congruence), validates `keys/grapheneos_allowed_signers` before SSH-verifying `GrapheneOS/kernel_pixel`, applies MTE & minimal symbol-export patches, runs Kleaf, executes full OpenSSL CMS + `kernelsu.ko` compiled-version + hardening + size + leak audits, and emits a failure diagnostic summary (`if: failure()`) on upstream drift.
   - `publish-release` (`contents: write`, `id-token: write`, `attestations: write`): re-verifies `SHA256SUMS.txt` and zero private keys, generates SLSA build provenance attestations for all 11 assets, and publishes a lean ~47 MiB GitHub Release.
2. **[`.github/workflows/ci-lint.yml`](.github/workflows/ci-lint.yml)** (~20s guard on every `push` / `pull_request`): runs `shellcheck`, `py_compile`, offline Python unit tests (`tests/test_ci_scripts.py`, including SIGPIPE `find | grep -q` anti-regression guard), 40-char Action SHA-pinning check, `allowed_signers` SHA-256 & multi-key fingerprint check, and zero-secret/zero-PII scan.
3. **[`.github/dependabot.yml`](.github/dependabot.yml)**: weekly automated GitHub Actions updates preserving 40-char SHA pins.

## Release Outputs (~47 MiB Lean Payload, 11 Attested Assets)

Raw Kleaf `boot.img`, `vendor_kernel_boot.img`, `system_dlkm.img`, and `vendor_dlkm.img` are **intentionally omitted** because GrapheneOS `build_dist.sh` signs only flat `out/muzel/dist/*.ko` modules — publishing raw Kleaf images risks accidental-flash soft bricks under `CONFIG_MODULE_SIG_FORCE=y`.

Each GitHub Release publishes:
- `Image.lz4`, `dtb.img`, `dtbo.img`
- `kernelsu.ko` (verified `marker_count=1`, OpenSSL CMS PKCS#7 valid)
- `ksuinit-aarch64` (pure static aarch64 ELF, `0x4000` `PT_LOAD` alignment, zero kallsyms fallback)
- `signed-modules.tar.zst` (all ~407 OpenSSL-CMS-verified flat `.ko` modules + `*.modules.load` / `blocklist` / `init.insmod.*.cfg`)
- `signing_key.x509` (public DER certificate only, verified RSA-4096 + embedded in `Image.lz4`)
- `muzel.config`, `KSU_SYMBOL_AUDIT.txt`, `BUILD_INFO.txt`, `SHA256SUMS.txt`

## Offline Phase 2 Assembly & Anti-Brick SOP

See [`docs/PHASE2_OFFLINE_SOP.md`](docs/PHASE2_OFFLINE_SOP.md), [`scripts/offline_patch_ota.sh`](scripts/offline_patch_ota.sh), and [`scripts/verify_phase2_parity.py`](scripts/verify_phase2_parity.py) (enforcing `official_image_lz4_sha256`, `dtbo.img`, `dtb.img`, fail-closed AVB flags/rollback-location, and full 36-partition `payload.bin` manifest parity across all 23 Google hardware-ARB firmware partitions).
