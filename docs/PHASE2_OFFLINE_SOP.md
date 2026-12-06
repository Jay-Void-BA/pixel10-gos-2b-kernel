# Phase 2 Offline Assembly & Anti-Brick SOP — Pixel 10 (`frankel` / `muzel`)

This document codifies the hard operational redlines for signing and flashing GrapheneOS Android 17 + Plan 2B (`CONFIG_KSU=m`) OTAs on **Google Pixel 10 (`frankel`, Tensor G5 `muzel`, `g5400i` baseband, `deepspace-17.x` bootloader, single-root `vbmeta`, `ext4` DLKM partitions)**.

All kernel/module compilation runs 100% in GitHub Actions (Phase 1). Local Phase 2 performs **zero compilation** — only binary assembly (`avbroot` + `afsr` + `ksud`) and offline private-key signing.

---

## 1. Hard-Brick Redlines (Irreversible — Never Violate)

1. **NEVER disable `OEM unlocking` while rooted and relocked**:
   - Keep `Developer options → OEM unlocking` **ON** permanently on a rooted `yellow`-state device, per `avbroot`'s anti-brick rule.
   - Maintain at least 2 offline encrypted backups of your `avb.key`, `avb_pkmd.bin`, `ota.key`, and `ota.crt` (with passphrases stored separately).
2. **Bootloader Hardware ARB (`avbroot#598`) — Never Downgrade & Align Both Slots**:
   - Official `frankel` OTAs contain 22 Google-signed SoC/firmware partitions (`abl`, `bl31`, `dbl`, `dram_init_0..9`, `gsa_*`, `tzsw`, `modem`, etc.).
   - **Never downgrade** to an older OTA/bootloader.
   - Whenever an update bumps `version-bootloader` (`deepspace-17.x`):
     1. Sideload the signed OTA once via Recovery, boot to desktop, unlock, and wait 3–5 minutes for Virtual A/B merge.
     2. Verify `snapshot-update-status:none` and `unlocked:no` in Bootloader (`fastboot getvar all`).
     3. Immediately sideload the **exact same signed OTA a 2nd time** via Recovery so both A/B slots hold the exact same hardware ARB bootloader version, then wait for the 2nd merge to finish before re-enabling modules.
3. **Never `fastboot flash` low-level firmware or partial kernel/DLKM partitions**:
   - Always flash full `avbroot`-signed OTAs via Recovery `adb sideload`.
   - Never flash raw Kleaf `.img` outputs — GrapheneOS `build_dist.sh` signs only flat `out/muzel/dist/*.ko` modules, leaving out-of-tree modules inside raw Kleaf `.img` unsigned.
4. **Never hand-edit `vbmeta` `rollback_index` or `flags`**:
   - `scripts/offline_patch_ota.sh` dynamically asserts that both Daily Root and Emergency Rescue OTAs preserve the exact official `vbmeta` and partition `rollback_index`, `flags == 0`, `Sha256Rsa4096`, and full descriptor set.

---

## 2. Soft-Brick & Security Redlines

- **Kernel-enforced `adb_root=0`**: `scripts/offline_patch_ota.sh` passes `--force-feature adb_root=0` to `ksud boot-patch`, locking `adb_root` OFF inside `/ksu_config` at module load time (preventing both accidental ADB-root privilege escalation and Pixel 10 `MTE_FORCE_ON` 8-byte stack alignment faults in upstream `adb_root.c`).
- **Never tap `Direct install` or `Uninstall` inside KernelSU Manager**: Modifying `init_boot` on-device breaks AVB verification on a locked device.
- **Keep `adb shell` (uid 2000) unprivileged**: Perform routine post-upgrade verification using rootless `adb shell getprop`, `adb shell uname -r`, and `fastboot getvar`.
- **Single-variable upgrades**: Do not combine a major GrapheneOS/QPR upgrade with a KernelSU version bump in the same flash.
- **Module lifecycle across upgrades (KernelSU v3 + Metamodule)**:
  1. Disable high-risk modules (Zygisk, LSPosed, hooks, and Metamodule on major QPRs) in KernelSU Manager **before** rebooting to Recovery (toggling OFF writes `/data/adb/modules/<id>/disable` without erasing configs).
  2. Complete OTA sideload, desktop verification, `snapshot-update-status:none`, and (if bootloader changed) the 2nd slot-alignment sideload + merge.
  3. Re-enable modules incrementally: **Metamodule first → low-risk scripts → high-risk hooks one by one**, rebooting after each.
- **Silence built-in GrapheneOS `System Updater` cleanly** (never strip APKs from `/system` or `/product`):
  - `adb shell pm disable-user --user 0 app.seamlessupdate.client` (reversible with `pm enable`), or revoke `Network` permission for `System Updater` in GrapheneOS App info.

---

## 3. Official OTA & CI Artifact Verification

1. **Official GrapheneOS `frankel-ota_update-<VER>.zip`**:
   - Note: GrapheneOS signs only `*-install-*.zip` factory images with SSH `.sig`; full `*-ota_update-*.zip` archives are verified offline via `avbroot ota verify --fail-if-missing` against GrapheneOS's official Pixel 10 (`frankel`) AVB public key (published SHA-256 fingerprint: `3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7`) and OTA certificate.
2. **CI Release provenance**:
   - Pass `--verify-attestation` to `scripts/offline_patch_ota.sh` (or loop `gh attestation verify <file> --repo <owner/repo> --signer-workflow "<owner/repo>/.github/workflows/build-muzel-ksu.yml" --deny-self-hosted-runners` one file at a time).

---

## 4. Three-Tier Emergency Escape Hatch

1. **Tier 1 — KernelSU Safe Mode (Zero data loss)**:
   - Wait until the yellow boot warning finishes and the **Google/GrapheneOS boot animation appears** (Linux kernel active), then **press and release Volume Down ≥ 3 times** (do *not* hold during bootloader, which enters Fastboot).
   - `ksud` disables all modules and skips Metamodule mounting so you can boot cleanly and remove the bad module.
2. **Tier 2 — Same-Key Pure Stock-Kernel Rescue OTA via Recovery (Zero data loss)**:
   - Hold Power + Volume Down → Bootloader → `Recovery mode` → `Apply update from ADB` → `adb sideload frankel-ota_update-<VER>-2b-rescue.zip` (version MUST be `>=` installed version; never downgrade).
3. **Tier 3 — OEM Unlocking Last Resort (Wipes data, prevents hard brick)**:
   - Because `OEM unlocking` remains enabled, `fastboot flashing unlock` always allows full recovery with official GrapheneOS factory images.
