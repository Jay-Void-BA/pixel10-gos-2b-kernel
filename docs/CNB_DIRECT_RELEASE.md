# 从 CNB 直接下载内核镜像并本地离线签名（Phase 1 → Phase 2）

本仓库的 CNB x86 内核流水线在 `verify_and_package.sh` + `sha256sum -c SHA256SUMS.txt`
+ 零私钥扩展名断言**全部通过之后**，会由 [`scripts/cnb_publish_release.py`](../scripts/cnb_publish_release.py)
把 **11 项 Phase-1 公开产物**直接发布到一个 **CNB Release**（标签命名空间 `cnb-phase1-*`）。

> 该 CNB Release 只是**可信的 Phase-1 编译验签镜像**，**不是** SLSA 权威发布道，也**不含任何私钥**。
> 唯一权威的 SLSA 发版仍是 GitHub Actions 的 [`build-muzel-ksu.yml`](../.github/workflows/build-muzel-ksu.yml)
> （带 `actions/attest-build-provenance` 证明）。两条道互不冲突：CNB 出 CNB Release，GitHub 出 GitHub Release。

## 1. 11 项产物清单（CNB Release 附件）

| 文件 | 说明 |
| :--- | :--- |
| `Image.lz4` | 已编译内核镜像（内嵌 `signing_key.x509` DER，`count=1`） |
| `dtb.img` / `dtbo.img` | 设备树 / overlay |
| `kernelsu.ko` | KernelSU LKM（OpenSSL CMS PKCS#7 验签通过，`marker_count=1`） |
| `ksuinit-aarch64` | 静态 aarch64 `ksuinit`（`0x4000` PT_LOAD 对齐） |
| `signed-modules.tar.zst` | 全部 flat `.ko`（OpenSSL CMS 验签）+ module load/blocklist/insmod 配置 |
| `signing_key.x509` | **公开** DER 证书（RSA-4096 + SHA-256），非私钥 |
| `muzel.config` | 内核 `.config`（含 31 项加固断言） |
| `KSU_SYMBOL_AUDIT.txt` | KernelSU 符号审计 |
| `BUILD_INFO.txt` | 构建元数据（含 `official_image_lz4_sha256`、`kernel_release` 等） |
| `SHA256SUMS.txt` | 上述 10 项的 SHA-256 清单 |

## 2. 从 CNB 下载

1. 打开 CNB 仓库页面 →「发布 / Release」→ 选择标签 `cnb-phase1-<kernel_pixel_tag>-ksu<ksu_version>-<kernel_pixel_sha8>-<signing_cert_sha8>`（按每次 Kleaf 构建的临时 RSA-4096 证书哈希隔离，彻底避免同内核重跑或升级 KernelSU 时不同 `RANDSTRUCT` 种子/签名密钥混拼）。
2. 下载全部 **11 个附件**到一个本地目录（例如 `./ci`）。务必 11 个齐全。
3. 校验完整性：

```bash
cd ./ci
sha256sum -c SHA256SUMS.txt
```

### 2.1（可选）一键下载脚本（零私钥接触）

下载只需 CNB 访问令牌（`CNB_TOKEN`，仅作 HTTP 认证），**绝不涉及任何离线签名私钥**
（`avb.key` / `ota.key` 等永远只留在本机）。CNB 的 Release 附件下载端点为
`GET /{repo}/-/releases/download/{tag}/{filename}`（302 跳转到限时地址）：

```bash
REPO="sladjkhfjklashfas/pixel10-gos-2b-kernel"
TAG="cnb-phase1-<kernel_pixel_tag>-ksu<ksu_version>-<kernel_pixel_sha8>-<signing_cert_sha8>"   # 以 Release 页面实际标签为准
export CNB_TOKEN=...                                    # 仅经环境变量，绝不写到命令行参数
mkdir -p ci && cd ci
for f in Image.lz4 dtb.img dtbo.img kernelsu.ko ksuinit-aarch64 \
         signed-modules.tar.zst signing_key.x509 muzel.config \
         KSU_SYMBOL_AUDIT.txt BUILD_INFO.txt SHA256SUMS.txt; do
  curl -fL --proto '=https' --retry 3 \
    -H "Authorization: Bearer $CNB_TOKEN" \
    "https://api.cnb.cool/$REPO/-/releases/download/$TAG/$f" -o "$f"
done
sha256sum -c SHA256SUMS.txt   # 11 项齐全且 SHA-256 一致才算下载成功
```

> 也可用 CNB CLI：`cnb releases get-releases-asset --repo <repo> --tag <tag> --filename <name>`
> （先 `cnb login`）；或直接在 Release 网页逐个下载。三种方式都**不接触任何签名私钥**。

## 3. 本地离线 Phase 2 签名（私钥绝不上云）

前置：本机需具备 `avbroot`、`afsr`、`ksud`（在 `PATH` 中）与 `python3`/`lz4`/`zstd`/`tar`，
且工作目录空闲磁盘 ≥ 32 GiB。私钥（`avb.key` / `ota.key`）**只在本机使用**，永不进入仓库、
CNB 或任何上传包：

```bash
bash scripts/offline_patch_ota.sh \
  --ci-dir ./ci --out-dir ./signed \
  --ota-in /path/to/official-ota.zip \
  --key-avb /path/to/avb.key --pkmd-avb /path/to/pkmd.bin \
  --key-ota /path/to/ota.key --cert-ota /path/to/ota.crt \
  --official-ota-cert /path/to/gos.crt --official-avb-pkmd /path/to/gos.pkmd \
  --min-ver=2026120600 \
  --current-bootloader=... --current-baseband=...
```

`--out-dir`、`--ci-dir`、`--ota-in` 与四个密钥相关参数均**必填**（缺任一将 fail-closed 退出）。
`offline_patch_ota.sh` 会做位对位 parity、AVB/回滚索引 fail-closed 校验、`payload.bin`
36 分区 manifest parity，并在本地用离线私钥重签后产出可刷入的 OTA。

## 4. 安全边界

- `scripts/cnb_publish_release.py` 仅上传**精确 11 项白名单**文件；拒绝任何额外文件/子目录/符号链接，拒绝任何私钥扩展名（`.pem/.key/.pk8/.p12/.jks/.keystore`）及文件头 PEM `PRIVATE KEY` 标记。
- 上传前重新计算并交叉核对 `SHA256SUMS.txt`，防止篡改。
- CNB 令牌仅经 HTTP `Authorization: Bearer` 头从环境变量读取；**绝不**出现在命令行参数、临时文件或日志中。
- `docker/Dockerfile.cnb-x86` 只包含公开工具链（apt + rustup 1.29.4 + Rust 1.100.1 + NDK r27c），**零私钥、零华为源、零 PII**。rustup / NDK 等第三方下载一律 HTTPS + 哈希锚定（rustup-init SHA-256、NDK SHA-1 + Pkg.Revision）；apt 因裸 `ubuntu:24.04` 基础镜像无 CA 证书、HTTPS 引导存在鸡生蛋死锁，改走 ubuntu 官方默认 HTTP 源并依赖 apt 的 GPG 签名校验包完整性（传输层 HTTP 不削弱供应链完整性）。
