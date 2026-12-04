# Pixel 10 (`frankel` / `muzel`) GrapheneOS Android 17 Kernel + KernelSU LKM CI

Reproducible GitHub Actions kernel builder for **Google Pixel 10 (`frankel` / Tensor G5 `muzel`, Linux 6.18 `-4k`)** running GrapheneOS Android 17 with upstream `tiann/KernelSU` compiled in-tree as a Loadable Kernel Module (`CONFIG_KSU=m`).

## Security & Supply-Chain Principles

- **Zero private keys in CI**: This repository and its GitHub Actions workflows never store, accept, or access AVB (`avb.key`) or OTA (`ota.key`) signing keys. CI produces only unsigned partition images, signed `.ko` modules (signed with Kleaf's ephemeral per-build RSA-4096 module key whose private half is discarded inside the runner), and a `SHA256SUMS.txt` manifest. All `init_boot` patching and OTA/AVB re-signing occur offline on a local workstation.
- **Strict SHA pinning**:
  - `GrapheneOS/kernel_pixel` is pinned to exact Release Tag + 40-char Commit SHA (never tracking force-pushed branches such as `17-qpr2-muzel`).
  - `tiann/KernelSU` is pinned to a 40-char Commit SHA containing Android 17 / 6.18 fixes (`ANDROID_GKI_VFS_internal` namespace import and SELinux kallsyms resolution).
  - All third-party GitHub Actions are pinned to 40-char Commit SHAs.
- **Hardening preserved**: Retains upstream GrapheneOS `CONFIG_MODULE_SIG_FORCE=y`, `CONFIG_RANDSTRUCT_FULL=y`, `CONFIG_CFI=y`, `CONFIG_KASAN_HW_TAGS=y`, `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`, `CONFIG_RUST=y`, `CONFIG_ANDROID_BINDER_IPC_RUST=m`, `CONFIG_LOCALVERSION="-4k"`, and explicitly disables `CONFIG_KSU_DEBUG`.

## Default Pinned Baseline

| Component | Pin |
| :--- | :--- |
| GrapheneOS OTA / `kernel_pixel` Tag | `2026113000` (`d31fb380a0627471bcf0d90baa8a20e136159800`) |
| `kernel_common-6.18` (via manifest) | `58c6344cf6c2103321b60b3bc50c5e5a6db7e6e5` |
| `kernel_build` (via manifest) | `5720ea70c1823c44acb7703edc68be3946312880` |
| `tiann/KernelSU` | `4fa3fc726a2f21a62c6a13601027ec32bdc2ff57` (`KSU_VERSION=32747`) |
| Build target | `./build_muzel.sh` (`//private/devices/google/muzel:muzel/dist`) |

## Outputs

Each workflow run uploads an artifact containing:

- `boot.img`, `dtbo.img`, `vendor_kernel_boot.img`, `system_dlkm.img`, `vendor_dlkm.img`
- `Image.lz4`, `dtb.img`
- `kernelsu.ko` (verified to carry `~Module signature appended~` from the same build)
- `signed-modules.tar.zst` (all flat `out/muzel/dist/*.ko` signed by the build's ephemeral key, `*.modules.load`, `*.blocklist`, `init.insmod.*.cfg`, `signing_key.x509` public cert, and `muzel.config`)
- `SHA256SUMS.txt`
