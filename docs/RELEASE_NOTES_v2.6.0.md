# Release Notes — `v2.6.0` & `mi-mirror-v1.0.0`（双仓库隔离）

> 状态：两个独立仓库均已在本地构建、测试与审计完毕，**尚未推送 GitHub 或创建正式 Release**（待确认后分别发布模块仓库 `Aurum807/mi-hyperconnect-modules` 的 Tag `mi-mirror-v1.0.0` 与主程序仓库 `Aurum807/mi-hyperconnect-lite` 的 Tag `v2.6.0`）。

---

## 一、主程序 Release：`v2.6.0`

**亮点摘要**：正式升级为模块化扩展架构，主程序继续保持轻量免安装、零官方二进制；重构分组折叠设置中心与 **「扩展中心」**（支持妙享桌面「一键安装 / 一键安装并启用」：内置包校验复用、GitHub / 国内加速镜像主备自动切换、本机组件/安装包自动检索及官网安全下载离线提取）、独立进程 `mi-mirror` 可选模块接入，并整合修复近期 GitHub Issues（`#36`、`#20`、`#22/#26`、`#34/#35`）。

### 主要更新
- **模块化主程序轻量化**：移除宿主内嵌的 D3D11/DXGI/MediaFoundation 视频渲染依赖，未安装可选模块时零妙享桌面入口、零 `CAST` 通道监听、不影响原有局域网互传与剪贴板功能。
- **设置中心分组折叠重构与「扩展中心」一键安装**：重构为「设备与扩展（本机与存储 / 扩展中心）」「文件传输」「剪贴板」「启动与系统」分组折叠布局；内置独立模块仓库 `Aurum807/mi-hyperconnect-modules` 的 `mi-mirror` Releases 下载地址与 SHA-256，优先校验复用内置模块包，缺包时自动在 **GitHub 直连 / 国内镜像 (`gh-proxy.com`)** 主备源间切换，并自动检索本机组件与安装包（缺失时从小米官网下载约 408 MB，固定字节数与 SHA-256、绝不执行安装包，提取校验后清理临时文件）；仍支持离线本地 `.zip` 安装、版本兼容检查、检查更新、一键回退及卸载（可选一并清理官方运行依赖）。
- **首页自动感知「妙享桌面」入口**：模块安装且依赖就绪后自动出现首页「妙享桌面」卡片与二级设备选择页（实时反映投屏状态，无需 `.flag` 文件或环境变量）。
- **安全与隔离**：独立进程通信采用双向 HMAC-SHA256 认证的 `mirror-ipc-v1` 回环协议，并挂载 Windows Job Object（`KILL_ON_JOB_CLOSE`），插件异常退出不影响主程序，不留残留进程。
- **整合修复**：
  - `#36`：修复 Windows 防火墙规则枚举漏读 `VT_DISPATCH` 及路径环境变量展开问题。
  - `#20`：修复澎湃机型认证后明文 `PeerPortRequest`（对端非零 `full` ID）被误拒问题。
  - `#22/#26`：修复单 Wi-Fi 笔记本切换手机 SoftAP 时旧 LAN 套接字 `10049` 错误误拆会话问题。
  - `#34/#35`：修复 Windows 注册 `"PNG"`、32bpp `CF_DIB`/`CF_DIBV5`（全零 alpha / 回退）及单图 `CF_HDROP` 截图剪贴板读取。
  - 保留 `BUG-1/2/3`、`R2-L01` 与退出账号服务撤回（`WithdrawForLogout`）修复。

### 主程序发布产物
- `mi-hyperconnect-win64.zip`（Windows 10/11 x64 免安装）— `6,000,931` 字节 · SHA-256 `fd60e790db7ead40d597d53f13376df7094ff1ff02fc9aa0f2d78d67bceeb658`
- `mi-hyperconnect-linux-x86_64.tar.gz`（Linux x86_64，由 GitHub Actions 自动构建）

---

## 二、独立模块仓库 Release：`Aurum807/mi-hyperconnect-modules` · `mi-mirror-v1.0.0`（正式 Release，与主仓库完全隔离）

**合规说明**：**本模块压缩包不包含任何小米官方闭源二进制文件**（`MiScreenShare.exe`、`libmirror.dll`、`avcodec.dll` 等）。用户须从本机小米官方互联安装包中通过内置 `mi-mirror-extract.exe` 离线提取并校验（绝不执行官方安装包）。

### 模块包含内容
- `mi-mirror.exe`：独立进程官方投屏桥接与高 DPI 悬浮底部导航栏（后台 / 主页 / 返回）。
- `mi-mirror-extract.exe`：零外部依赖的官方安装包离线提取与数字签名/SHA-256 校验工具（基于纯 Rust `sevenz-rust2`）。
- `module-manifest.json`：模块清单（`schema_version: 1`、`api_version: mirror-ipc-v1`、`min_host_version: 2.6.0`、文件校验与 15 项官方依赖指纹）。
- `README.md`、`LICENSE`、`THIRD_PARTY_NOTICES.md`。

### 模块发布产物（`Aurum807/mi-hyperconnect-modules`）
- `mi-mirror-win64.zip`：`510,279` 字节 · SHA-256 `cc866909c9d8cedc198d65bf8086f3fab48faf4bffb7929b89187240544565ac`
- `mi-mirror-extract-win64.zip`：`491,569` 字节 · SHA-256 `c5b4227ee1d2b12b102358e59dd729fe7e671a6659250fa6c4fb8fba6f9523ec`
- `mi-mirror-SHA256SUMS.txt`

[妙享桌面 v1.0.0 模块与校验清单](https://github.com/Aurum807/mi-hyperconnect-modules/releases/tag/mi-mirror-v1.0.0)
