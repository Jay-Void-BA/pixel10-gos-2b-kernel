# Phase 2 Offline Assembly & Anti-Brick SOP — Pixel 10 (`frankel` / `muzel`)

This document codifies the hard operational redlines for signing and flashing GrapheneOS Android 17 + Plan 2B (`CONFIG_KSU=m`) OTAs on **Google Pixel 10 (`frankel`, Tensor G5 `muzel`, `g5400i` baseband, `deepspace-17.x` bootloader, single-root `vbmeta`, `ext4` DLKM partitions)**.

All kernel/module compilation runs 100% in cloud CI (Phase 1: CNB-first validation via `.cnb.yml` + GitHub Actions authoritative Release & SLSA publisher via `.github/workflows/build-muzel-ksu.yml`). Local Phase 2 performs **zero compilation** — only binary assembly (`avbroot` + `afsr` + `ksud`) and offline private-key signing.

---

## 1. Hard-Brick Redlines (Irreversible — Never Violate)

1. **NEVER disable `OEM unlocking` while rooted and relocked**:
   - Keep `Developer options → OEM unlocking` **ON** permanently on a rooted `yellow`-state device, per `avbroot`'s anti-brick rule (verify visually in Developer Options — GrapheneOS blocks `adb shell getprop sys.oem_unlock_allowed`).
   - Maintain at least 2 offline encrypted backups of your `avb.key`, `avb_pkmd.bin`, `ota.key`, and `ota.crt` (with passphrases stored separately).
   - **Critical limitation (`avbroot#598`)**: `OEM unlocking` protects against software/AVB/key-loss lockouts, **NOT** hardware bootloader anti-rollback (ARB) bricks!
2. **Bootloader Hardware ARB (`avbroot#598`) — Never Downgrade & Align Both Slots**:
   - Official `frankel` OTAs contain **36 partitions** = **23 Google hardware-signed SoC/firmware partitions** (`abl`, `bl31`, `cap`, `cpm`, `dbc`, `dbl`, `dram_init_0..9`, `dram_phy`, `gc`, `gdmc`, `gsa_bl1`, `gsa_fw`, `modem`, `tzsw`) + **1 single-root `vbmeta`** + **12 AVB-chained partitions**.
   - **Never downgrade** to an older OTA/bootloader: per `avbroot#598`, *"once you upgrade ... and successfully boot into the OS once, any downgrade will result in a hard brick. Bricks caused by anti-rollback are not recoverable, regardless of what `OEM Unlocking` is set to."*
   - Pass `--min-ver <installed_ver>` and `--current-bootloader <installed_bl>` to `scripts/offline_patch_ota.sh` so the script automatically blocks downgrades and flags bootloader version bumps.
   - Whenever an update bumps `version-bootloader` (`deepspace-17.x`):
     1. Sideload the signed OTA once via Recovery, boot to desktop, unlock, and wait 3–5 minutes for Virtual A/B merge.
     2. Verify `snapshot-update-status:none` and `unlocked:no` in Bootloader (`fastboot getvar all`).
     3. Immediately sideload the **exact same signed OTA a 2nd time** via Recovery so both A/B slots hold the exact same hardware ARB bootloader version, then wait for the 2nd merge to finish before re-enabling modules.
3. **Never `fastboot flash` low-level firmware or partial kernel/DLKM partitions**:
   - Always flash full `avbroot`-signed OTAs via Recovery `adb sideload`.
   - Never flash raw Kleaf `.img` outputs — GrapheneOS `build_dist.sh` signs only flat `out/muzel/dist/*.ko` modules, leaving out-of-tree modules inside raw Kleaf `.img` unsigned.
4. **Never hand-edit `vbmeta` `rollback_index`, `rollback_index_location`, or `flags`**:
   - `scripts/offline_patch_ota.sh` + `scripts/verify_phase2_parity.py` fail closed on any missing AVB field, assert `flags == 0` across **all** header & descriptor entries, assert `rollback_index_location == 0`, assert exact `vbmeta` `rollback_index` / `Sha256Rsa4096` / descriptor set, and verify the full **36-partition `payload.bin` manifest** (proving all 23 Google firmware partitions + 4 untouched AVB partitions remain 100% bit-for-bit identical, `max_timestamp`/`security_patch_level` unchanged, and `super` dynamic group + VAB COW headroom verified).

---

## 2. Soft-Brick & Security Redlines

- **Kernel-enforced `adb_root=0`**: `scripts/offline_patch_ota.sh` passes `--force-feature adb_root=0` to `ksud boot-patch` and asserts exact bytes `/ksu_config == b"force_feature=adb_root:0"`, locking `adb_root` OFF at module load time (preventing both accidental ADB-root privilege escalation and Pixel 10 `MTE_FORCE_ON` 8-byte stack alignment faults in upstream `adb_root.c`).
- **KernelSU v3.3.2+ Volume-Up fastbootd caveat**: Upstream `v3.3.2` (`fdd2012b`, via commit `de71f67f`) added a Volume-Up 3x early-boot fastbootd rescue hook (without a 5s timer; held-key auto-repeat `val==2` counts). It cannot unlock or bypass AVB on a locked Pixel 10, but avoid pressing/holding Volume Up during boot animation (if triggered accidentally, simply choose `Reboot system now` in `fastbootd`).
- **UAPI upgrade order (v6 `32747` → v7 `32767`)**: Always sideload the new KernelSU kernel OTA, boot to desktop, and confirm the new kernel/slot actually booted (`adb shell uname -r` / `fastboot getvar current-slot`) **before** running `adb install -r` for the matching Manager APK. Never pre-install a newer-UAPI Manager APK on an older-UAPI kernel.
- **Pre-flash dual-slot check (`slot-unbootable:b:yes`)**: Before entering Recovery to sideload, check `fastboot getvar all 2>&1 | grep -E "current-slot:|slot-unbootable:|snapshot-update-status:"`. If the inactive slot reports `slot-unbootable:b:yes`, only the active healthy slot (`a`) is currently bootable as fallback; ensure you keep the same-key Rescue OTA (`-2b-rescue.zip`) ready and disable all high-risk modules first. After sideloading, verify the target slot becomes active (`slot-successful:<new>:yes`, `slot-unbootable:<new>:no`) rather than silently falling back to the old slot.
- **Never tap `Direct install` or `Uninstall` inside KernelSU Manager**: Modifying `init_boot` on-device breaks AVB verification on a locked device.
- **Keep `adb shell` (uid 2000) unprivileged**: Perform routine post-upgrade verification using rootless `adb shell getprop`, `adb shell uname -r`, and `fastboot getvar`.
- **Single-variable upgrades**: Do not combine a major GrapheneOS/QPR upgrade with a KernelSU version bump in the same flash (minor point patches within the same Android QPR baseline and identical 23/23 ARB firmware — e.g. `2026120600 -> 2026121600` on Android 17 QPR2 `CP4A.261205.008.B3` — still require disabling all high-risk modules beforehand and booting the new kernel before installing the new Manager APK).
- **Module lifecycle across upgrades (KernelSU v3 + Metamodule)**:
  1. Disable high-risk modules (**NeoZygisk / Vector**, Zygisk, LSPosed, hooks, and Metamodule on major QPRs) in KernelSU Manager **before** rebooting to Recovery (toggling OFF writes `/data/adb/modules/<id>/disable` without erasing configs).
  2. Complete OTA sideload, desktop verification, `snapshot-update-status:none`, and (if bootloader changed) the 2nd slot-alignment sideload + merge.
  3. Re-enable modules incrementally: **Metamodule first → low-risk scripts → high-risk hooks one by one**, rebooting after each.
- **Silence built-in GrapheneOS `System Updater` cleanly** (never strip APKs from `/system` or `/product`):
  - `adb shell pm disable-user --user 0 app.seamlessupdate.client` (reversible with `pm enable`), or revoke `Network` permission for `System Updater` in GrapheneOS App info.

---

## 3. Official OTA, Parity & CI Artifact Verification

1. **Official GrapheneOS `frankel-ota_update-<VER>.zip` (Fail-Closed by default)**:
   - GrapheneOS signs only `*-install-*.zip` factory images with SSH `.sig` (and verifies `kernel_pixel` git tags via ECDSA P-521 + legacy Ed25519 in `keys/grapheneos_allowed_signers`, checked by `scripts/check_allowed_signers.py`).
   - Full `*-ota_update-*.zip` archives are verified offline by `scripts/offline_patch_ota.sh` (fail-closed by default) via `avbroot ota verify --fail-if-missing` against GrapheneOS's official Pixel 10 (`frankel`) OTA certificate (pinned SHA-256: `f48ad1f626b21dc9781b5c1c6f2c00b1e5b5d0aace2ba80772efdccd677de36d`) and AVB public key (pinned 1032 B SHA-256: `3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7`; neither pin may be emptied), and require `--min-ver` + `--current-bootloader` (fail-closed unless `--unsafe-skip-arb-check` is explicitly passed; `--current-baseband` is also verified when provided).
2. **Kernel / DTB / DTBO / Vendor-Module Parity (`scripts/verify_phase2_parity.py`)**:
   - Enforces 4 hard gates before signing: (1) Linux kernel release match (`-dirty` stripped; an upstream `kernel_common` `-g<sha>` rebase such as GrapheneOS `2026121600` is accepted only when series/ABI/suffix match identically AND all 3 cryptographic anchors below match bit-for-bit) & `BUILD_INFO.txt` `kernel_release` + `vermagic` consistency, (2) bit-for-bit `official_image_lz4_sha256` match against official `boot/kernel.img` (catches vendor-module-only kernel updates), (3) bit-for-bit `dtbo.img` match, and (4) bit-for-bit `vendor_kernel_boot/dtb.img` match.
3. **CI Release provenance (All 11 GitHub Release assets)**:
   - For official GitHub Releases published by `.github/workflows/build-muzel-ksu.yml`, pass `--verify-attestation` to `scripts/offline_patch_ota.sh` (verifies all 11 files in the Release one by one via `gh attestation verify --repo <owner/repo> --signer-workflow "<owner/repo>/.github/workflows/build-muzel-ksu.yml" --deny-self-hosted-runners`).
   - Note: CNB `kernel-x86` runs (`.cnb.yml`) and `cnb-first-dispatch.yml` fallback builds are build/verification runs only and do not publish GitHub Releases or SLSA attestations; never mix `Image.lz4` and `signed-modules.tar.zst` across different builds (`offline_patch_ota.sh` enforces unified `vermagic` against `BUILD_INFO.txt`).

---

## 4. Three-Tier Emergency Escape Hatch

1. **Tier 1 — KernelSU Safe Mode (Zero data loss)**:
   - Wait until the yellow boot warning finishes and the **Google/GrapheneOS boot animation appears** (Linux kernel active, before `post-fs-data`), then **press and release Volume Down ≥ 3 times** (do *not* hold during bootloader, which enters Fastboot).
   - `ksud` disables all modules and skips Metamodule mounting so you can boot cleanly and remove the bad module.
2. **Tier 2 — Same-Key Pure Stock-Kernel Rescue OTA via Recovery (Zero data loss)**:
   - Hold Power + Volume Down → Bootloader → `Recovery mode` → `Apply update from ADB` → `adb sideload frankel-ota_update-<VER>-2b-rescue.zip` (version MUST be `>=` installed version; never downgrade).
3. **Tier 3 — OEM Unlocking Last Resort (Wipes data; does NOT recover Hardware ARB bricks)**:
   - Because `OEM unlocking` remains enabled, `fastboot flashing unlock` recovers software/AVB/key-loss/Recovery lockouts with official GrapheneOS factory images (wiping user data).
   - **Does NOT recover Hardware Bootloader ARB bricks (`avbroot#598`)** — never downgrade and always double-sideload when `version-bootloader` bumps!
