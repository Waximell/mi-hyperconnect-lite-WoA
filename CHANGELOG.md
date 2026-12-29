# Changelog

## v2.6.1 (2026-12-29)

- 加快电脑换网后的局域网设备发现，适用于开启或关闭高速传输的情况。新地址稳定后重新绑定，短暂断网保留缓冲，直连结束后重新核对局域网连接。
- 局域网建连遇到临时地址不可用（如 Windows 10049）时在原网卡最多重试 3 次，额外等待合计 350 毫秒。
- 换网后取消绑定旧网卡的连接任务，清理过期重试等待，防止旧结果覆盖新连接。
- 手机向电脑发送文件时，首条符合来源限制的 TCP 连接就绪后即可继续接收文件请求，其余通道并行建立，最多 8 条。保留接收确认和数据校验。

- 扩展中心优先提供随应用附带的妙享桌面 1.0.1，已安装 1.0.0 时可离线更新。进入扩展中心后自动检查更新，保留手动检查和回滚入口。
- 妙享桌面支持分别设置右键、中键和两个侧键。修改后重新投屏生效。改善主页切换、重复建屏及官方投屏组件占用提示。
- 网络切换清理连接时优先使用当前会话的本地地址。诊断区分 UDP 未到达、来源不符、解析失败和已到达但关联未完成，补充对端关闭传输通道提示。
- Windows 截图按 PNG、DIBV5、DIB、单图文件顺序尝试解码，允许延迟提供图像的剪贴板重试两次。
- MSVC 构建加入程序图标资源，供资源管理器右键菜单使用。

## v2.6.0 (2026-12-28)

**模块化发布架构升级 · 可选独立妙享桌面模块（`mi-mirror-v1.0.0`）· 应用内模块下载与管理页（GitHub 直连 / 国内镜像）· 本地官方依赖提取与数字签名校验工具（`mi-mirror-extract.exe`）· 整合近期 GitHub Issues 修复（`#36`、`#20`、`#22/#26`、`#34/#35`）**

### 模块化架构与妙享桌面可选模块
- **主程序零侵入轻量化（`Cargo.toml`、`crates/app/Cargo.toml`、`crates/app/src/main.rs`）**：
  - 移除宿主内嵌视频解码/渲染依赖（`Direct3D11` / `DXGI` / `MediaFoundation` / `Media::Audio` / `mirror_win.rs`），主程序保持免安装、解压即用、零官方二进制。
  - 未安装 `mi-mirror` 模块时首页完全隐藏「妙享桌面」入口，后台零 `accept_channel(CAST)` 监听与额外资源占用；安装并校验依赖后自动在首页显示「妙享桌面」二级设备选择菜单（无需手动创建 `.flag` 文件或修改环境变量）。
- **独立插件与本机 IPC 隔离（宿主 `crates/app/src/mirror_adapter.rs` + 独立仓库 `Aurum807/mi-hyperconnect-modules` 中的 `modules/mi-mirror/src/Bridge.cs`、`Nav.cs`）**：
  - 采用双向 HMAC-SHA256 认证的 `mirror-ipc-v1` 本机回环协议与 Windows Job Object（`KILL_ON_JOB_CLOSE`），插件异常退出不影响主程序，且无残留 `mi-mirror.exe` / `MiScreenShare.exe`。
  - 修复独立读取线程监听 `disconnected` 与动态 `screen_update` 旋转/缩放推送、命名管道 `ERROR_MORE_DATA` 分片重组、高频空转悬停事件过滤与 `WriteFile` 短重试、多显示器混合 DPI `MonitorFromRect` 工作区与顶部栏双点命中同步。
- **独立官方依赖本地提取器（独立仓库 `Aurum807/mi-hyperconnect-modules` 中的 `modules/mi-mirror/extractor/`、`mi-mirror-extract.exe`）**：
  - 基于纯 Rust `sevenz-rust2`（Apache-2.0）零拷贝 `OffsetReader` 解析小米官方安装包嵌入的 7z 载荷，**绝不执行官方安装程序**，逐一校验全部 15 个组件的 Authenticode 数字签名（`北京小米智能科技有限公司`）、PE `FileVersion` 与 SHA-256，支持 `--verify-only`、`--allow-signed-newer`、`--json`。
- **设置中心分组折叠重构与「扩展中心」一键安装（`crates/core/src/modules.rs`、`crates/core/src/mirror_setup.rs`、`crates/app/src/ui.rs`）**：
  - 设置中心重构为分组折叠布局（「设备与扩展 → 本机与存储 / 扩展中心」、「文件传输」、「剪贴板」、「启动与系统」），将设备名与接收目录收拢至「本机与存储」二级页，界面更清爽。
  - 「扩展中心」内置 `mi-mirror` 模块独立仓库（`Aurum807/mi-hyperconnect-modules`）GitHub Releases 下载地址与固定 SHA-256，支持 **「一键安装 / 一键安装并启用」**：优先校验并复用内置模块包，缺失时自动在 **GitHub 直连 / 国内加速镜像（`gh-proxy.com`）** 主备源间切换下载；继续支持进度条与取消下载、离线本地 `.zip` 安装、检查更新（强制从 GitHub 直连获取 `SHA256SUMS`）、一键回退上一版本及卸载（可选一并清理已提取官方依赖）。
  - 妙享桌面安装完成后自动检索本机已有组件与安装包，缺失时从小米官网安全下载（固定字节数与 SHA-256，绝不执行安装包）并离线提取校验签名/版本后自动清理临时文件。
  - 支持 `module-manifest.json`（接口版本、宿主最低/最高版本范围、文件完整性校验）；模块源码、提取器与 CI/Release 工作流已独立拆分至 `Aurum807/mi-hyperconnect-modules`（`mi-mirror-v1.0.0`），与主仓库完全隔离。

### 整合已验证的核心修复
- **Issue `#36`（`crates/app/src/firewall.rs`）**：修复 `INetFwRules::_NewEnum` 返回 `VT_DISPATCH` 时 `IUnknown::try_from` 静默跳过规则的问题（改用 `IDispatch` 提取并展开 `%ENV%` 路径）。
- **Issue `#20`（`crates/core/src/session/actor/data.rs`）**：修复部分澎湃机型在认证完成后发送明文 `PeerPortRequest` 且 `full` 字段填入对端非零 ID 时被误拒的问题。
- **Issue `#22/#26`（`crates/core/src/session/actor.rs`、`physical.rs`）**：修复单 Wi-Fi 笔记本切换手机 SoftAP 时旧 LAN 套接字触发 `os error 10049` 导致整条会话提前断开的问题。
- **Issue `#34/#35`（`crates/app/src/daemon.rs`）**：增强 Windows 剪贴板图片读取，支持注册格式 `"PNG"`、32bpp `CF_DIB`/`CF_DIBV5`（全零 alpha 修复及解码失败回退）和单图 `CF_HDROP`（兼容 PixPin/Snipaste 等截图工具）。
- **其余可靠性加固**：`BUG-1`（`36018` 回退）、`BUG-2`（P2P 宽限期与冷却）、`BUG-3`（mDNS 接口防抖）、`R2-L01`（`net_bypass` 缓冲扩容重试）、退出账号前 `WithdrawForLogout` 服务撤回。

---

## v2.5.1 (2026-12-26)

**互传加速与建连优化（定向 SSID 扫描 / ACM 快速回退 / 有线 PC 15s P2P 复用 / 并行 MiExpress 通道与 4 MiB TCP 缓冲）· 纯 Rust Windows 经典蓝牙 RFCOMM 入站通道 · 防火墙/剪贴板/会话/DPI 深度审查闭环修复**

### 传输速度与建连优化
- **Wi-Fi Direct 建连提速与有线 PC 复用（`crates/core/src/transport/p2p_win.rs`）**：
  - 改用定向 `WlanScan(Some(ssid))`（150ms 等待）并注册 `WLAN_NOTIFICATION_SOURCE_ACM` 实时回调（按网卡 GUID 与目标 profile 精确过滤），两次 ACM 关联失败即快速回退局域网，已关联 L2 时避免重复 `WlanConnect`。
  - 有线以太网 + Wi-Fi 双连 PC 新增 `15s` P2P SoftAP 复用保活（纯 Wi-Fi 笔记本仍保持传完即刻恢复原 Wi-Fi），连续发文件免重复切网。
- **MiExpress TCP 发送端并发建连与缓冲调优（`crates/core/src/features/mishare/express.rs`）**：
  - 8 通道改为 `JoinSet` 并发建连，并为发送端 socket 启用 `TCP_NODELAY` 与 `4 MiB` 收发缓冲调优。
- **纯 Rust Windows 经典蓝牙 RFCOMM 服务（`crates/core/src/transport/ble/rfcomm_win.rs`、`ble/mod.rs`）**：
  - 通过标准 Winsock2 `AF_BTH` / `BTHPROTO_RFCOMM` 注册小米 Lyra SDP UUID（`0000fcc0-36a2-11ea-8467-484d7e99a198`），零专有驱动与 UAC，带流式 `0x55 0xAA` 组帧、非阻塞入队、并发上限 16 与 10s 发送超时保护。

### 深度审查修复与可靠性加固
- **Windows 防火墙冲突检测与 COM 诊断（`crates/app/src/firewall.rs`、`diagnostics.rs`、`scripts/windows-dist/`）**：
  - 一键放行后自动审计是否存在更高优先级的 TCP/UDP/ANY 入站 `BLOCK` 规则冲突并直接报错提示；诊断页改用只读 COM 枚举替代 `netsh` 解析，彻底消除中文系统 GBK 乱码与旧路径误判；批处理脚本统一转为标准 Windows `CRLF` 行尾并透传提权退出码。
- **剪贴板同步与多设备稳定性（`crates/app/src/daemon.rs`、`crates/core/src/features/clipboard/`）**：
  - 多设备同步仅在全部目标成功后提交去重状态；敏感/空剪贴板清空基线并支持 Windows 同内容重复制；新增 8 MiB 文本 / 64 MiB 图片上限提示与哨兵防刷日志；占用时重试 3 次，入站图片解码前后复核序号，发布前递增 `generation` 并在伴随文件拉取失败时保留已拉取文本/HTML。
- **会话、MiShare 与 UI 边界修复（`crates/core/src/session/`、`mishare/receive.rs`、`crates/app/src/ui.rs`、`win32_window.rs`）**：
  - 经由 `fail_upgrade` 与超时/取消切回 LAN 的 P2P 升级失败路径统一授予 10s `idle_timeout` 宽限期；所有文件落盘完成后尾部协议错误降级告警不再假报失败，空闲通道帧间重置静默退出。
  - 修复双开阻断态（`ipc_blocked`）下禁止覆盖配置文件与重复托盘；补充 Win10 1607 `PMv1` DPI 回退与更新窗同缩放跨屏重钳；脱敏规则补充公网/CGNAT IPv4（仅保留 `169.254.0.0/16` 链路本地）。

---

## v2.5.0 (2026-12-26)

**新增 Windows 原生 BLE 靠近发现与非局域网 PC→手机直连 · 应用内原生 COM 防火墙一键 UAC 放行（零脚本防杀软误报）· 小米云端 `dm/lyra` 设备名同步与退出自动解绑 · 手机→电脑局域网/代理/大文件传输与 Win10 高 DPI 专项修复**

### 新增与优化
- **Windows 原生 BLE 靠近发现与跨网 PC→手机传输（`crates/core/src/transport/ble/`、`crates/app/src/daemon.rs`）**：
  - 完整实现 Lyra BLE `0x55 0xAA` 分片/重组与 IEEE CRC-32、`0xFCC0`/`0xFC66` TLV 扫描与广播、无配对 GATT 客户端/服务端及 `Session::connect_ble`/`accept_ble`。
  - 电脑与手机不在同一局域网时，支持通过蓝牙 BLE 发现附近手机并自动握手拉起 Wi-Fi Direct 直连传输，且将非局域网 LAN 探测回退上限压至 `2.5s`（已有退避记录时直接走 BLE）。注：受 Windows WinRT 标准接口限制，非局域网「手机主动发电脑」暂不支持，开启热点或处于同一局域网时支持完整双向高速互传。
  - 同步上报本机蓝牙 MAC（`bt_mac`）至小米云端；`BlePeripheral::is_healthy()` 自动监听休眠唤醒与蓝牙开关异常并重建广播。
- **应用内一键配置 Windows 防火墙（`crates/app/src/firewall.rs`、`crates/app/src/main.rs`、`crates/app/src/ui.rs`）**：
  - 在「功能与设置」新增「Windows 防火墙入站放行 → 一键配置」按钮，彻底告别 PowerShell/CMD 派生脚本，改为 100% 原生 Windows COM API（`INetFwPolicy2` / `INetFwRule`）+ 自提权（`--configure-firewall`），覆盖 `Domain / Private / Public`（`LocalSubnet`）并清理历史重复规则，兼容卡巴斯基等安全软件不误报。
  - 提权失败时通过标准用户预建临时文件回传精确 COM 错误码与步骤说明，设置页文本自动裁剪并支持悬停查看完整详情。
- **小米云端设备生命周期集成（`crates/core/src/identity/account.rs`、`crates/app/src/daemon.rs`）**：
  - 新增 `dm/lyra/deleteDevice`（退出登录时先尝试云端解绑本机设备，消除手机端残留旧电脑图标）、`dm/lyra/updateDevice`（启动/登录/改名时同步自定义名称与蓝牙 MAC 至小米云端）与 `dm/lyra/pullDeviceInfo`。

### 手机→电脑传输与 Win10 高 DPI 修复
- **手机→电脑入站连接与代理/多网卡兼容（`crates/core/src/session/actor/logical.rs`、`sdk.rs`、`crates/app/src/daemon.rs`）**：
  - 仅在开启「高速传输（Wi-Fi 直连）」时对外宣告 `WifiCapabilities::gc_capable()` 与 `p2p_device_address`，切换开关时自动重连生效。
  - 入站 SDK UDP 绑定 `0.0.0.0:0` 并对齐 MiExpress TCP 逻辑（支持多物理网卡、透明代理/TUN 场景与回退地址，收到非匹配 `sdk_id` 控制帧静默忽略不误拆通道）；缺少手机证书缓存时给出清晰中文指引。
- **修复 >60s 大文件传输空闲通道误超时（`crates/core/src/features/mishare/receive.rs`）**：移除多通道有序传输模式下空闲 lane 首字节 `60s` 读超时，防止长时间大文件接收被空闲通道提前中断。
- **Win10 原生标题栏自动迁移与跨屏高 DPI 修复（`crates/core/src/config.rs`、`crates/app/src/ui.rs`）**：
  - 引入 `config_version = 2` 一次性迁移，为老配置中的 Win10 用户自动开启系统原生标题栏并兼容所有局部保存路径；隐藏原生标题栏模式下的重复内嵌关闭按钮。
  - 使用 `EnumDisplayMonitors` + `system_dpi_scale()` 重写跨屏位置钳制与窗口坐标记录，混合 DPI 多屏拖拽与重开不再错位或裁切。

### 多轮全量审查修复
- **恢复 `reqwest` 的 `socks` 与 `rustls-tls-native-roots` 特性（`V250-H01`）**：避免纯 SOCKS5 代理静默回退直连与系统根证书校验失败。
- **修复开机自启对账编码与转义（`V250-M01`）**：Windows 改用 `RegGetValueW` 原生读取 UTF-16 `REG_SZ`；Linux 统一 XDG 转义。
- **并发与资源清理闭环（`DS-M1`～`DS-M3`、`DS-L1`～`DS-L2`、`FIN-L1`～`FIN-L2`、`V250-L01`～`V250-L02`）**：单调 `attempt_id` 防止陈旧建连回包覆盖新连接；`StartCleanupGuard` 与 `upgrade_ble_to_p2p` 异常路径确保释放 BLE/P2P 句柄；消除 `ipc-writer` 2ms 空转轮询；加固损坏 `install-id` 备份命名。

### 测试验证
- `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks` 零警告通过；`cargo test --workspace` 全量通过。

---

## v2.4.5 (2026-12-25)

**新增剪贴板定向同步（按设备白名单）· 新增局域网 PC 传 PC（实验性开关，默认关闭）· 新增二级设置页面 · 修复逻辑槽位路由与 `net_bypass` 缓冲区重试（R2-L01）**

### 新增与优化
- **剪贴板定向同步与二级设置页（`crates/core/src/config.rs`、`crates/app/src/daemon.rs`、`crates/app/src/ui.rs`）**：
  - 新增 `ClipboardSyncMode`（`All` / `AllowList`）与 `clipboard_target_peers` 配置字段，后台由 `ClipboardSyncPolicy` 实时 `watch` 广播，勾选/取消设备后立即生效，未选设备不收发任何剪贴板内容。
  - 将剪贴板同步提示与定向设备列表收拢至浅色模式二级页面「剪贴板定向同步与提示」，保持主设置页简洁。
- **局域网 PC 传 PC（实验性，默认关闭）（`crates/core/src/transport/lan.rs`、`crates/core/src/session/`、`crates/app/src/daemon.rs`、`crates/app/src/ipc.rs`、`crates/app/src/ui.rs`）**：
  - 新增 `lan_pc_transfer_enabled`（默认 `false`）及二级页面「局域网 PC 互传（实验性）」，关闭时零端口监听、零 mDNS 广播，对现有手机互传零影响。
  - 新增共享 UDP/KCP `LanListener`（动态端口、私网 IPv4 白名单、并发上限 16）与 `Session::accept_lan`，配合确定性防双连 Tie-breaker 与跳过 P2P 切网；关闭或退出即刻停止监听并发送 RFC 6762 `Goodbye (TTL=0)`。
  - 补齐 `PhysicalFrame::sync_reply`、入站 `PhysicalSyncRequest` 处理、被动入站 PC 同步至发送页设备列表，并修复 `network_transport` / `send_inner` / `close_frame` 逻辑槽位统一优先使用 `c.peer_local`，通过本地双 `Session` 环回双向（PC-A ↔ PC-B）8 通道 MiExpress 文件互传端到端测试。
- **修复 `net_bypass::interface_index_for_ipv4` 缓冲区扩容重试（`R2-L01`，`crates/core/src/transport/net_bypass.rs`）**：对齐 `discovery.rs`，增加 `TABLE_GROWTH_SLACK_BYTES = 4096` 增长余量、4 字节对齐 `Vec<u32>` 缓冲与最多 2 次 `ERROR_INSUFFICIENT_BUFFER (122)` 重试，并补充单元测试。

- **多轮全量静态审查闭环（`H-01`、`M-01`～`M-04`、`L-01`～`L-03`、`R-01`、`R3-L01`）**：
  - 统一入站 PC 会话键提升、剪贴板动态身份与统一锁序原子搬迁，消除周期性 mDNS 冗余刷新及延迟建链键失配；
  - `LanListener::bind(0.0.0.0, 0)` 按活跃物理局域网网卡逐个绑定共享端口并设置 `IP_UNICAST_IF`，在网络接口变更时自动重绑（失败时清理广播与状态），避免入站 PC KCP 回包在透明代理/TUN 环境下走错虚拟网卡；
  - `RefreshDevices` 严格按开关过滤 PC、`connect_with_p2p` 对 PC 强制关闭 P2P、防双连 Tie-breaker 统一剥离 mDNS 后缀、剪贴板广播循环逐设备复核白名单且无关白名单变更不误唤醒 `WaitForToggle`。

### 测试验证
- `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks` 与 `cargo test --workspace` 全量通过（`mi-core` **119**、`mi-hyperconnect` **89**、`mi-proto` **13**，共 **221 passed, 0 failed**）。

---

## v2.4.4 (2026-12-25)

**全量多轮审查加固（46 项闭环，含 R-01/R-02/N-01～N-05）· 新增 mDNS 服务广播与退出 `Goodbye (TTL=0)` · 密钥更新 FIFO 与 P2P/LAN 10049–10051/10065 退避宽限（#22/#26）· 出站 `AuthExchange.kind` 单调递增（#30）· 持续包含 PR #28 / Issue #23**

### 新增与优化
- **发送文件页面两行设备名称显示（`crates/app/src/ui.rs`）**：优化设备球标签排版，按中英文显示宽度自动两行居中换行（含中英文混排词边界断行），完整展示长设备名并更新 GitHub 界面预览图。
- **修复 Windows 应用内自动安装静默闪退与进程路径复核（`crates/core/src/updater.rs`、`crates/app/src/ipc.rs`）**：移除 `CreateProcessW` 互斥的 `DETACHED_PROCESS | CREATE_NO_WINDOW` 标志组合，改用 `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` + `Stdio::null()` 并增加 `250ms` 启动探测；强杀前二次核对 PID 路径与 `StartTime` 防复用误杀；下载资产与 `SHA256SUMS.txt` 严格绑定 `download/{tag}/{asset}` 防镜像降级，`load_update_payload` 复验 `html_url`。
- **Windows 10 自动默认开启系统原生标题栏（`crates/core/src/config.rs`、`crates/app/src/ui.rs`）**：通过 `ntdll!RtlGetVersion` 识别真实系统 Build 号，Windows 10 及更早版本（Build `< 22000`）默认自动开启「系统原生标题栏（高 DPI 兼容）」，Windows 11 及 Linux 保持默认关闭，尊重用户后续手动切换；跨进程配置锁增加归属 token 防陈旧 `Drop` 误删新锁。
- **自定义本机名称 IME 输入状态识别（`crates/app/src/ui.rs`）**：追踪输入法 `Preedit` / `Commit` 状态，输入法组字或刚回车上屏时按 `Enter` 不提前结束编辑，仅在输入状态结束后按 `Enter` 才提交保存。
- **核心回归与可靠性收敛（`p2p_win.rs`、`fetch.rs`、`logical.rs`、`ui.rs`、`daemon.rs`、`diagnostics.rs`、`package-release.ps1`、`ci-release.yml`）**：修复 P2P drain 吞排队 offer（`M-03`）、剪贴板大文件拉取被 30s 失败分支硬截断（`M-09`）、发送等待 60s 超时误报成功覆盖层（`M-15`）、升级回退 `fallback_grace_until` 无条件有界宽限（`M-02`）；未实现入站 LAN 监听前暂不对外广播未监听端口（`M-04`）；统一 CI 与本地发布包内容及前置校验。

### 稳定性、并发与安全修复（全量审查 + 三轮复审）
- **旧版本接管（takeover）安全收敛与编码修复（H-01 / I3-1 / I3-N1，`crates/app/src/ipc.rs`）**：移除 `daemon.ipc` 缺失/损坏时广域强杀其它路径同名进程并删除其 exe 的高风险分支，接管仅针对已验证 `IpcEndpoint` 对应的 PID 与路径；强杀脚本改用逐目标独立 `try/catch` + UTF-8 Base64 路径编码，枚举与强杀均使用无 BOM UTF-8 并在 Rust 侧额外剥离前导 `U+FEFF` 双保险。
- **扫码登录与账户事务原子化（H-02 / M-19 / M-20 / M-23 / R-01 / K3-N1，`crates/core/src/identity/account.rs`、`crates/app/src/daemon.rs`）**：新增 `complete_login_guarded` 将 `allow_commit` 校验、目录 swap、`index.json` 写入与 `gate.pending` 入队收入同一同步临界区，彻底消除幽灵登录、取消后误删同 ID 账号（R-01）与 `fetch_user_profile` 撞号竞态；启动时在 `load_active()` **之前**同步执行 `recover_interrupted_swaps()`；`remove` 先删目录再改索引；启动清理跳过 1 小时内新建 staging 目录；重命名后同步更新 `account.directory`。
- **IPC 关窗可靠刷写与 FIFO 屏障（H-05 / M-22，`crates/app/src/ipc.rs`、`daemon.rs`、`ui.rs`、`logging.rs`、`diagnostics.rs`）**：新增 `IpcOutMsg::{Cmd, Flush}` FIFO 写入通道，`UpdateConfig`、`UpdateWindowPos`（含 `on_exit` 直写兜底）、首向导 `StartService` 与 `Shutdown` 均走 `send_reliable` 并在关窗前通过 `Flush` 确认真正写出；多 GUI 窗口拆分独立日志角色 `ui` / `ui-send` / `ui-update` 并纳入诊断扫描。
- **剪贴板严格串行化与防误广播（H-07 / M-11 / M-12，`crates/app/src/daemon.rs`）**：无对端时持续刷新基线避免首连误发旧内容；引入 `clip_op_lock` 严格串行化入站写入与 watcher（消除 `.await` 交错），且仅在发送/保存成功后才提交去重状态，失败自动回退 `last_seq`。
- **协议、KCP 与背压修复（H-04 / M-01～M-05 / M-16 / R-02 / G2-N3 / H3-N1，`crates/proto/src/messages/media.rs`、`crates/core/src/session/`、`crates/core/src/features/clipboard/fetch.rs`）**：出站对齐 `8 MiB` 上限并按 `65499B` 对称分片加密；`closing_since` 2s 回收与未认证出站超时清理；`service_request_sent` 与 `service_responded` 后移消除反压卡死；`Networking` 拒绝即唤醒；`Closing`/`Closed` 状态单调不可逆；`MediaActor` 启用 `biased;`、锚定 `next_kcp_tick`、拆分 `transient_recv_errors` 并增加单槽 `deferred_event` KCP 级背压；`clipboard/fetch.rs` 直接复用 `incoming` 消除 >16 MiB 剪贴板文件假背压 15s 卡死（R-02），失败时清理 UUID 父缓存目录（N-03）。
- **P2P / WLAN 与网络容错（H-03 / M-06～M-10 / N-01 / L-03 / R4-1 / R4-3，`crates/core/src/transport/p2p_win.rs`、`lan.rs`、`session/actor/physical.rs`）**：`handle_offer` 任意 `Err` 立即 `cancel_link_upgrade`；`grant_fallback_grace()`（10s）下沉至实际 `respond_peer_port == Ok(())` 后覆盖全部 7 条 fallback 路径；`parse_wlan_interfaces` 与 `parse_current_wlan_profile_for_iface` 按目标网卡块隔离解析；`netsh` 回退仅在仍连临时 P2P 时断开、恢复成功才清 restore state；`taskkill /T /F /PID` 清理超时进程树；排空前先订阅 `offer_events` 防漏收 `LinkUpgradeFailed`；`PhysicalActor::flush` 与 `receive/physical.rs` 对齐在 `upgrade.is_some()` 时退役主链路（N-01）；抽取共享 `is_transient_udp_error` 统一覆盖 `10049..=10051 | 10065` 与 `ENETUNREACH` 并退避；`WlanScan` 失败不空睡。
- **文件传输、配置锁、更新器与构建脚本（M-14 / M-15 / M-17 / M-18 / M-21 / M-24～M-28 / L-01 / L-02 / L-04 / N-02 / N-04 / N-05）**：接收文件发布前校验 SHA-256；`express.rs` 增加 `ChannelCloseGuard` 与 `DataSockets::Drop` 取消中止防泄漏；`AppConfig::save_merging_disk_fields` 与全写入口共用 `CrossProcessConfigLock`（2s 超时失败报错）；非法接收目录输入不污染 `config` 并在失焦时回滚；`shell_menu` 仅在获取主 daemon 锁后注册；自安装同步复制 `scripts/`、`.bat` 与 `README*.md`；`html_url` 严格校验拦截 `..`/`%2e`/凭据（N-02）；登录代理优先环境变量；防火墙诊断按块解析入站 Allow 规则；小屏设置页补外层 `ScrollArea`；`build.rs` 支持 linked worktree `commondir`；`SHA256SUMS.txt` 仅输出独立发布的 zip 哈希（N-04）；Linux `.desktop` 转义特殊字符（N-05）。
- **出站 `AuthExchange.kind` 单调递增（Issue #30 诊断对齐）**：按会话单调递增并补充出站 `PairClient Auth` 日志，待老机型（如 Xiaomi 11 Ultra）真机日志复测确认。
- **Linux `fc-match -s` 增加超时与候选上限（R4-2，`crates/app/src/ui.rs`）**：`1800ms` 超时 + stdout 排空 + 最多 32 个去重候选；持续包含已合并的 **PR #28（Issue #23，感谢 @SavingPot）**。

### 诊断与体验改进
- **入站 UDP 源 IP 丢包限频告警与超时精准提示（`sdk.rs`、`daemon.rs`、`diagnostics.rs`）**：区分提示入站 UDP（含可能为密钥不匹配）与 MiExpress TCP 超时排查项；`36018` 文案明确纯有线无 Wi-Fi 场景“可能会立即返回 36018”。
- **细节修复（`ui.rs`）**：`AccountUpdated` 仅在切换账号/退出时清发送等待；60s 超时改为非终态提醒不误报失败；刷新二维码/切账号立即清旧纹理；断连自动关窗增加锁存防重复触发；进程内回退补齐弹窗转发。

### 测试补充
- 累计新增/更新多组单测，全量 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks` 与 `cargo test --workspace`（`mi-core` **114**、`mi-hyperconnect` **86**、`mi-proto` **13**，共 **213 passed, 0 failed**）全部通过。

---

## v2.4.3 (2026-12-25)

**合并 PR #28 修复 Linux 中文方框（Issue #23）· 修复托盘退出残留窗口（#25）、`update_key` 背压死锁、P2P 升级宽限与 `WlanScan`（#22/#26）· 补齐防火墙热点规则、稳定设备 ID（#21）、自安装原子回滚与多项审查修复**

### 协议、网络与并发修复
- **修复入站明文 `PeerPortRequest` 被拒与密钥同步竞态（Issue #20 / #2，`crates/core/src/session/actor/data.rs`、`logical.rs`、`channel.rs`、`sdk.rs`）**：认证完成后放行结构合法的入站明文 `PeerPortRequest`；重复请求仅在已加密帧时同步更新 `trans_key` 并通过独立 `watch` 通道投递至 `MediaActor`（避免普通发送队列背压堵死 session actor），回复入队失败不破坏旧密钥，明文重复请求绝不覆盖已认证密钥。
- **P2P 升级宽限与 `WlanScan` 优化（Issue #22 / #26，`crates/core/src/session/actor.rs`、`transport/p2p_win.rs`）**：`upgrade` 进行期间豁免 primary `idle_timeout` 误杀；Windows P2P 加入前主动触发一次 `WlanScan` 避免盲连旧 BSS；会话关闭时立即置取消标志并中止等待、恢复原 Wi-Fi。
- **防火墙热点规则与 CI 打包统一（Issue #2 / #20，`scripts/windows-dist/`、`scripts/package-release.ps1`、`.github/workflows/ci-release.yml`）**：`Public` 入站规则由 `192.168.49.0/24` 调整为 `LocalSubnet`（仍严格绑定 `-Program $exe`），并由 CI 与本地打包共享 `scripts/windows-dist/` 完整启动、防火墙与卸载脚本；CI 增加 Win/Linux `--version` 冒烟与 Tag 版本校验。
- **接收文件生命周期与磁盘预检优化（`crates/core/src/features/mishare/receive.rs`）**：文件发布落盘后不再因后续尾块错误按路径回删；磁盘预检避免单文件 2× 冗余预留，TCP lane 等待时限提升至 `135s`。

### 账号、更新与系统集成
- **稳定设备 ID 与登录/退出事务加固（Issue #21，`crates/core/src/identity/account.rs`、`daemon.rs`）**：基于保留在账号目录外的 `install-id` 派生稳定 `device_id`（不同账号互不关联）；修复重登覆盖旧凭证与切账号退出复活旧账号问题，退出清理失败不再误报已清理。
- **登录 HTTP 系统代理与 SOCKS 支持（Issue #5，`Cargo.toml`、`common/system_proxy.rs`、`identity/http.rs`、`identity/qr.rs`）**：复用 Windows 系统代理探测并启用 `rustls-tls-native-roots` 与 `socks`；补充 401 阶段信息、时钟/代理提示与 `callback-signed` 重试。
- **更新自安装原子回滚与异步解压（`crates/core/src/updater.rs`、`ui.rs`）**：Windows 更新完成后支持「立即安装重启」，后台线程解压并验版本，采用精确路径/PID 停进程、`.bak` 备份替换与启动存活确认失败自动回滚；修复安装失败错误卡被成功卡遮蔽问题。
- **开机自启对账与进程 takeover 校验（`daemon.rs`、`ipc.rs`）**：主守护进程启动时对账注册开机自启；`force_stop_windows_pids` 终止前二次核对目标进程映像路径防止 PID 复用误杀。
- **剪贴板写入结果校验与旧缓存清理（`daemon.rs`）**：剪贴板写入系统成功后才提交去重值并发成功日志/弹窗；启动清理跳过符号链接清除旧版 `<uuid>/` 缓存。

### 界面与跨平台体验
- **Linux CJK 字体通过 `fontconfig` 加载并校验 face index（PR #28，Issue #23，感谢 @SavingPot）**：查询 `fc-match -s` 获取 `(path, index)`（正确选中 Noto Sans CJK OTC 的简体中文 face）并经 `ab_glyph` 校验字形，补齐 Arch/Fedora/Debian 等跨发行版兜底路径。
- **修复托盘退出后空闲窗口残留（Issue #25，`ipc.rs`、`ui.rs`）**：`ipc-reader` 退出时立即 drop sender 并调用 `request_repaint()`，GUI 检测到远程 daemon 断连即主动关闭。
- **修复 Linux 编译阻断与接收提示（Issue #4b，`ui.rs`、`popup_win32.rs`）**：修复 `install_now: Option<PathBuf>` 跨平台类型推断；非 Windows 平台明确提示关闭自动接收将拒收全部来文件。
- **Win10 DPI Manifest、更新窗排版与 Star 提示（Issue #5，`build.rs`、`win32_window.rs`、`ui.rs`）**：双目标嵌入 `PerMonitorV2` manifest、切换 `GetDpiForMonitor` 并补 DPI 诊断日志；非设置页补 `ScrollArea`；修复发送队列误清空与更新窗留白；新增发送满 5 次轻量 Star 提示（含 `--preview-step 8`）。

---

## v2.4.2 (2026-12-24)

**修复 Linux 发布包启动即 GTK panic（Issue #19）· 补充未加密入站 SDK 帧无敏感结构化诊断日志（Issue #20）**

### 跨平台与诊断修复
- **Linux 托盘切换至 `ksni` 纯 D-Bus 后端（Issue #19，`Cargo.toml`、`Cargo.lock`）**：将 `tray-icon` 改为 `default-features = false, features = ["ksni"]`，移除默认 `libappindicator` / GTK3 后端依赖，彻底解决 Linux 下 `--daemon` 与 GUI 启动即报 `GTK has not been initialized` panic 的问题。
- **补充未加密/pre-auth 数据帧脱敏结构摘要（Issue #20，`crates/core/src/session/actor/data.rs`）**：在 `rejected unencrypted or pre-auth data frame` 告警日志中新增 `outgoing` 与 `describe_rejected_sdk_payload()` 输出（仅记录帧长度、`ctrl_kind` 与 `ChannelBody` 结构类型/`key_len`/`id_match`/`port_nonzero`，**绝不输出原始字节、密钥或对端标识**），用于安全定位部分机型（如 REDMI K90 Ultra）在入站通道发送 `encrypted=false` `Sdk` 帧的具体类型，避免盲目放宽解密门禁。

### 测试补充
- 新增 `session::actor::data::tests::describe_rejected_sdk_payload_omits_secrets_and_summarizes_type` 单测。

---

## v2.4.1 (2026-12-24)

**修复 Wi-Fi 直连升级协商早退回旧 LAN 导致发送失败（Issue #18）· 优化防火墙直连子网规则 · 合入 PR #12 弹窗层级与子进程复用改进**

### 协议与网络修复（Issue #18）
- **修复 `UpgradeState::Client` 过早超时回退旧 LAN IP（`crates/core/src/session/actor.rs`）**：将 `UPGRADE_LAN_FALLBACK_DEADLINE` 由 `8s` 提升至 `24s`（严格覆盖 `p2p_win::DEFAULT_P2P_JOIN_TIMEOUT = 14s` 以及 DHCP/DAD 重试与物理链路接入余量，同时保持 `<= UPGRADE_CLIENT_DEADLINE = 30s`），避免 PC 切入手机 5 GHz SoftAP 过程中提前终止升级并回退到已断线的旧 LAN 地址。
- **增加已失效 LAN IP 回退保护（`crates/core/src/session/actor/logical.rs`）**：Windows 下执行 `fallback_quick_peer_port_to_lan` 前先校验原 LAN IPv4 是否仍绑定在活跃网卡；若网卡已脱离原 LAN，则跳过绑定并输出告警，避免向手机返回不可达的旧 LAN 端口。
- **防火墙配置脚本补充 Wi-Fi 直连热点子网规则（`scripts/package-release.ps1`）**：`scripts\config-firewall.ps1` 在原有 `Private / LocalSubnet` 规则之外，新增仅面向 `mi-hyperconnect.exe` 的 `Public / 192.168.49.0/24`（`MiHyperConnectLite-Rust-P2P-TCP` / `UDP`）入站放行规则，解决 Windows 将 `DIRECT-*` 临时热点默认识别为「公用网络」时拦截 `192.168.49.x` 媒体包导致关联超时的问题（卸载 `-Remove` 同步移除全部 4 条规则）。
- **机型提示**：部分强依赖 `medium=32` 的机型（如 Xiaomi 15 Ultra）在普通路由器局域网下若关闭「高速传输（Wi-Fi 直连）」可能拒绝在 LAN 完成媒体关联；此类机型请在非热点局域网场景开启该开关，或直接连接手机个人热点使用。

### 界面与 IPC 改进（PR #12，感谢 @FitzzZOwO）
- **修复子弹窗层级被主界面遮挡（`crates/app/src/ui.rs`）**：为「局域网设备」「运行日志」「日志诊断与反馈」三个弹窗补充 `.order(egui::Order::Foreground)`。
- **避免重复拉起发送窗口并回收 Linux 子进程（`crates/app/src/ipc.rs`）**：已有 `--send-ui` 客户端在线时仅广播聚焦而不再重复 spawn；非 Windows 平台新增 `spawn_reaped()` 避免僵尸进程。

### 测试补充
- 新增 `session::actor::logical::tests::upgrade_lan_fallback_deadline_covers_p2p_join_timeout` 单测，防止 `UPGRADE_LAN_FALLBACK_DEADLINE` 再次回退到小于 `JOIN_TIMEOUT`。

---

## v2.4.0 (2026-12-23)

**新增自动检查更新与国内镜像源滑块 · 「高速传输（Wi-Fi 直连）」默认局域网/热点优先 · DPAPI 凭证加密与五轮审查加固**

### 新功能
- **自动检查更新与独立更新窗口（`crates/core/src/updater.rs`、`crates/app/src/ui.rs`、`crates/app/src/main.rs`）**：
  - 启动主界面时后台静默抓取 GitHub Releases 最新稳定版；发现新版本时仅在底栏提示 `发现新版本 vX.Y.Z · 点击更新`，不打断当前操作。
  - 在设置页最底部新增 **「检查更新」** 按钮：
    - 检测到新版本时弹出独立浅色新窗口，展示版本对比、发布日期与更新说明，并提供 **「GitHub / 国内镜像（`gh-proxy.com`）」** 滑块切换下载源（偏好自动持久化至 `config.json`）。
    - 已是最新版本时不弹窗，仅将按钮文本临时切换为绿色 **「已是最新版本」** 3 秒后自动恢复。
  - 下载过程严格限定 HTTPS 与受信任域名（`github.com`、`api.github.com`、`release-assets.githubusercontent.com`、`objects.githubusercontent.com`、`gh-proxy.com`），流式写入 `.part` 临时文件并校验 `SHA256SUMS.txt` 后才原子落盘，支持取消下载与 Windows 系统代理自动识别。
  - 新增 `--preview-step 7` 预览参数用于检查新版本更新窗口布局。

### 传输策略与个人热点修复（Issue #2）
- **新增「高速传输（Wi-Fi 直连）」开关，默认优先局域网/热点（`config.rs`、`session/`、`daemon.rs`、`ui.rs`）**：
  - 响应社区反馈（Issue #2 评论）：默认 `high_speed_transfer = false`，在已有局域网/热点连接时不主动发起 `SERVER_QUERY(GC-only)` 切换 PC Wi-Fi 至 P2P SoftAP，避免打断当前网络与热点连接；仍保留 `PhysicalSync` 中的 `wifi_proto` 能力声明以防止 HyperOS CN 返回 `LogicalClose(36018)`。
  - 用户在设置中开启「高速传输（Wi-Fi 直连）」后，实时下发至所有在线会话（无需重连），普通路由器局域网下可按需切换 Wi-Fi Direct 提速；BLE 链路仍自动保留 P2P 升级能力。
- **识别手机个人热点网关并防止瞬态空接口误杀会话（`discovery.rs`、`logical.rs`、`p2p_win.rs`、`daemon.rs`）**：
  - 新增跨平台 `is_peer_default_gateway(local_ip, peer_ip)`（Windows 使用 `GetIpAddrTable` + `GetIpForwardTable`，Linux 复用 `/proc/net/route`）。当对端本身就是当前网卡默认网关（即 PC 直接连接手机个人热点）时，即便开启了「高速传输」也跳过 P2P SoftAP 协商并直接走热点链路，同时在 `spawn_inbound_p2p_handler` 增加防御性拦截。
  - 修复 `MdnsEvent::NetworkChanged([])` 瞬间空接口快照在仍有活跃会话时清空设备表并强制关闭会话导致 `file receive cancelled` 的问题。
- **设置页布局调整**：微调卡片间距与行高，容纳「高速传输」开关与底栏「检查更新」入口（`WIN_H_SETTINGS` 调整为 `804.0`）。

### 安全、体验与稳定性加固（Issues & 深度审查修复）
- **DPAPI 凭证加密与安全自愈（`#4a` / `B4` / `B4-IO`）**：Windows 下 `credentials.json`、`device-key.pem` 及扫码暂存凭证改为 `MIHCDP1\0` DPAPI 加密存储，旧明文首次读取自动原地迁移免重登；坏 key 隔离重生成，瞬时 `io::Error` 直接上抛不误轮换设备身份。
- **剪贴板动态启停与去中继（`#4c`）**：关闭剪贴板同步时不再打开服务或落盘缓存，运行中关闭主动通知手机停发；移除手机 → 手机中继转发。
- **设置页高 DPI 滚动、设备名编辑与交互完善（`#5` / `#6` / `#8` / `#11` / `B1` / `B9`）**：150% DPI 下自动钳制窗高并支持滚动（`WIN_H_SETTINGS = 888.0`）；新增「本机设备名称」编辑卡片与恢复主机名；Windows 双击模式挂载原生右键菜单（打开主界面/发送文件.../退出）；可点控件补充手型光标；托盘不可用时关窗不再隐藏。
- **更新校验与可靠性修复（`B2` / `B3` / `B8` / `B10` / `B11` / `N2` / `V7-S1`）**：直连与镜像均强制校验官方 `SHA256SUMS.txt`（无校验一律拒绝下载）；缓存会话失效仅在 Offer/Progress 发出前自动重试；保存配置前直读磁盘合并最新 `update_source`；Networking 被拒及时关闭会话防泄漏；补齐 Linux spawn 环防护、日志脱敏边界及剪贴板/断连计数；卸载脚本（`#4d`）补充交互式清理选项。

### 测试补充
- 新增 `updater` 单测：`semver_parsing_and_comparison`、`source_url_rewriting_and_validation`、`parse_sha256sums_handles_plain_and_binary_marker`、`parse_windows_proxy_formats`、`parse_release_json_filters_prerelease_and_untrusted_assets`。
- 新增 `config` 单测：`v240_fields_roundtrip_snake_case`（并扩展旧配置兼容性断言）。
- 新增 `session::actor::logical` 单测：`inbound_p2p_decision_respects_lan_first_and_hotspot_gateway`。

---

## v2.3.2 (2026-12-23)

**修复 PC → 手机发送文件卡在“等待对端确认接收”回归 · 修复 Windows Wi-Fi Direct P2P 连接瞬态 `10049` 竞态**

### 协议与连接修复
- **修复 `v2.3.0` 安全加固导致的 MiShare 发送超时回归（`crates/core/src/session/actor/data.rs`）**：
  - HyperOS 在 `com.miui.mishare.connectivity:miLyraShareTransfer` 完成账号认证后，会以 `encrypted=false` 头发送明文 `ChannelBody::PeerPortResponse` 控制帧（后续 MiExpress TCP 数据仍使用 32 字节临时密钥做 AES-128-GCM）。`v2.3.0` 一刀切拒绝了所有明文 `Sdk` 帧，导致发送端卡在 `WaitingForPhone`（“等待对端确认接收…”）30 秒后超时。
  - 新增严格白名单校验 `is_valid_plaintext_peer_port_response()`：**仅**在账号认证已完成、出站通道尚未关联、`frame.kind == DataKind::Sdk`、且明文严格解码为 `PeerPortResponse` 且 `request_id == expected_sdk_id` 时放行；`Networking`、`CAMERA_METADATA` 及其他一切明文帧保持拒绝。
  - 实测（Xiaomi 17 Pro / 局域网）：同账号免确认直连，**97.8 MB 文件 0.93s（~105 MB/s）、4.70 GB 文件 41.3s（~114 MB/s）** 一次完成。
- **修复 Windows Wi-Fi Direct P2P 升级时的 `WSAEADDRNOTAVAIL (10049)` 竞态（`crates/core/src/transport/p2p_win.rs`）**：
  - Windows `wlanapi` 关联完成后，`if_addrs` 可能抢在 Event `8001` 与 IP 表/DAD 注册就绪前返回 `192.168.49.x`，导致立刻 `bind`/`connect` 报错 `10049` 并误拆刚连上的 P2P 配置文件。
  - `join_softap_blocking` 新增 `interface_index_for_ipv4` 与 UDP `bind`/`connect` 就绪探测（遇瞬态 `AddrNotAvailable`/`10049`/`10051` 继续等待 DAD 完成且不重复触发 `WlanConnect`）；`handle_offer` 新增 `bind_and_connect_p2p_socket` 瞬态重试（最长 3 秒且受 `deadline` 约束）。
- **测试补充**：新增 `allows_only_matching_plaintext_peer_port_response_after_auth` 与 `addr_not_ready_matches_windows_dad_and_unreachable_errors` 单元测试。

---

## v2.3.1 (2026-12-22)

**安全依赖升级与 CI 审计修复：清零 `cargo-audit` 全部高危漏洞与 unsound 警告 · 修复 dsh 审查 3 项残留问题**

### 安全与依赖修复
- **清零 `cargo-audit` 漏洞与 unsound 警告（`Cargo.toml`、`Cargo.lock`、`account.rs`、`auth.rs`）**：
  - 依赖总数由 `608` 精简至 `536`：`3 vulnerabilities` → **`0`**，`1 unsound` → **`0`**，`9 unmaintained` → **`2`**（仅剩 macOS `metal` 链路的 `paste` 与上游 `ab_glyph`/`epaint` 依赖的 `ttf-parser`）；
  - 升级 RustCrypto 协议栈（`p256 0.14`、`ecdsa 0.17`、`x509-cert 0.3`、`der 0.8`、`spki 0.8`、`pkcs8 0.11`、`signature 3`、`sha1/sha2 0.11`、`hkdf 0.13`），消除 `crypto-bigint 0.5.5` 计时侧信道通告（`RUSTSEC-2026-0387`）；
  - 移除 `eframe` 默认 `accesskit` 特性，消除 `quick-xml 0.30.0` 两项高危 DoS 漏洞（`RUSTSEC-2026-0194`、`RUSTSEC-2026-0195`）及 `zbus_names 3`/`zvariant 4` 告警；
  - 升级 `tray-icon 0.28`（`libappindicator 0.10` / `gtk 0.19` / `glib 0.22`）与 `rfd 0.18`（MSRV 同步调整为 `1.92`），消除 Linux `glib 0.18.5` unsound 警告（`RUSTSEC-2024-0429`）及 `proc-macro-error` / `zbus 5` 未维护告警。
- **CI `audit` 任务最小权限修复（`.github/workflows/ci-release.yml`）**：
  - 工作流顶层收敛为 `contents: read`，为 `audit` 任务单独授予 `checks: write` 解决 `Resource not accessible by integration` 报错，为 `release` 任务单独授予 `contents: write`。

### dsh `v2.3.0` 审查残留修复与细节加固
- **消除 Unix `/tmp` 可预建目录回退并前置根目录校验（`paths.rs`、`common/mod.rs`、`main.rs`、`config.rs`、`account.rs`）**：
  - 移除 Unix 下 `/tmp/mi-hyperconnect-lite-<euid>` 回退路径，新增 `try_config_dir()`/`try_data_dir()`/`ensure_trusted_app_dirs()`，在读取日志、配置与账号（含 `--send` CLI）前先校验目录及祖先归属与权限并 fail-closed。
- **Unix 升级后自动收紧旧日志与目录权限（`common/mod.rs`、`common/logging.rs`）**：
  - `ensure_private_dir_sync` 与 `open_private_append_file` 对当前用户拥有的既有 `0755` 目录及 `0644` 日志（含轮转备份 `.log.1`）自动通过打开后的句柄收紧为 `0700` / `0600`。
- **严格校验 `userId`（`identity/qr.rs`）**：
  - 仅接受非空且非 `"null"` 的字符串或正整数，避免缺失/`null` 时生成 `accounts/null-pc`；补充单测。
- **其它加固与打包修复**：
  - `clipboard/fetch.rs` 序列号比对改为 `u32::from(sequence)`、`clipboard/mod.rs` 在 `send_networking` 成功后才递增发布代际、`mishare/express.rs` 校验 `lanes` 范围 `1..=16`、`config.rs` 不可读配置备份改用 `create_new` + `0600`、`scripts/package-release.ps1` 以无 BOM UTF-8 生成 `.bat` 启动脚本。

---

## v2.3.0 (2026-12-22)

**全面安全与稳定性加固：会话抗畸形帧、剪贴板缓存/基线/敏感内容保护、IPC 双向挑战应答、MiShare 落盘与 MOTW 竞态消除、KCP C 层 OOM 防护**

### 安全与协议加固
- **KCP C 层与传输层防护（`ikcp.c`、`kcp.rs`、`lan.rs`、`net_bypass.rs`）**：
  - `ikcp.c` 为 `ikcp_ack_push` 增加上限（`65536`）与位移溢出保护，OOM 时优雅丢弃多余 ACK 而非调用 `abort()` 崩溃进程；为 `ikcp_input` 中的 `ikcp_segment_new` 补充空指针判空返回错误；
  - `kcp.rs` 在安全 Rust 入口逐段校验整个 UDP 数据报（防止多段畸形包触发部分状态污染）；
  - `lan.rs` 关闭 Windows `SIO_UDP_CONNRESET` 并对瞬时 UDP 错误与发送队列字节上限分级处理；`net_bypass.rs` 将 `IP_UNICAST_IF` 绑定失败提升为 `warn` 日志以便诊断排查。
- **会话与协议帧健壮性（`session/actor.rs`、`actor/data.rs`、`actor/sdk.rs`、`proto/src/messages/lyra/physical.rs`）**：
  - 持久化 `deadline_tick` 消除持续流量下的心跳/超时饿死；`hardware-service` 回复改用非阻塞 `try_send` 消除 actor 死锁；
  - 帧错误按主/次链路独立计数且忽略未认证畸形帧；新增 `PhysicalFrame::try_encode()` 避免超长帧静默截断；
  - 媒体通道补充代际标识、`MAX_ACCEPTED_CHANNELS` 上限、发送字节预算与发送截止时间。
- **IPC 双向 HMAC-SHA256 挑战应答与认证隔离（`ipc.rs`、`identity/account.rs`）**：
  - IPC 握手升级为双向随机 nonce + HMAC-SHA256 挑战应答（token 不再明文上线），并增加写超时与 512 KiB 行上限；
  - 修复 IPC 客户端握手后 `BufReader::into_inner()` 丢弃预读缓冲导致吞掉初始化事件的问题（改为直接移入读取线程并复用 `reader`）；
  - `account.rs` 统一使用禁重定向 HTTP 客户端，在写入 `cert2.pem`/`cert3.pem` 前先在内存中完成证书链签发者与签名校验，并为扫码登录临时目录 `.staging/<uuid>` 引入 RAII `StagingDirGuard` 自动清理。

### 文件互传、剪贴板与日志可靠性
- **MiShare 接收与落盘加固（`mishare/receive.rs`、`daemon.rs`）**：
  - 修复单次 MiShare 控制通道关闭误杀整条 Lyra 会话与剪贴板的问题（仅在 `sess.is_closed()` 时结束会话）；
  - 接收策略 `resolve_receive_policy` 改为逐 offer 动态读取自动接收开关；
  - 磁盘空间检查移至用户确认后并加入并发预留与 `create_new` 复制回退空间校验，新增低速涓流超时、EOF 残包检测与残留 `.partial` 清理；
  - **消除 MOTW 竞态**：在 `hard_link` 前对暂存文件写入 `:Zone.Identifier`，并在 `create_new` 复制回退创建空目标文件后、写入正文前即写入 `:Zone.Identifier`。
- **剪贴板同步与缓存保护（`clipboard/mod.rs`、`fetch.rs`、`serve.rs`、`daemon.rs`）**：
  - 缓存上限提升至 `256 MiB` 并加锁与活跃路径保护，避免 >32 MiB 文件刚拉取即被自删；发布失败时回滚本地历史记录；
  - 入站剪贴板阻塞写入 `spawn_blocking` 内复查 `account_epoch` 与同步开关，防止登出/关闭同步后残留写入系统剪贴板；首次连接与重登录正确推进剪贴板序列号基线。
- **日志轮转、配置回退与 UI/诊断修复（`common/mod.rs`、`logging.rs`、`config.rs`、`ui.rs`、`popup_win32.rs`、`diagnostics.rs`、`discovery.rs`、`p2p_win.rs`）**：
  - Windows `open_private_append_file` 补充 `FILE_READ_ATTRIBUTES`（`0x0080`），修复 `file.metadata()` 读取长度失败导致日志轮转异常的问题，并支持轮转重开失败后的退避恢复；
  - 配置损坏时自动备份原文件并回退至保守关闭默认值；
  - 修复 `p2p_win.rs` 的 `saw_direct` 竞态、`SendFiles` 统一复用 `connect_with_p2p`、`discovery.rs` 失效 mDNS daemon 清理与 `NetworkChanged` 可靠投递、`ui.rs` 发送等待状态卡死/接收目录失焦保存/诊断整体超时、`popup_win32.rs` 鼠标捕获与动态倒计时，以及 `diagnostics.rs` 脱敏补全 `Authorization`/`Proxy-Authorization`/IPv6/点分 MAC。
- **发布脚本加固（`scripts/package-release.ps1`）**：相对 `$PSScriptRoot` 解析仓库路径、默认执行构建并拦截过期产物、校验路径不含重解析点，同步升级版本至 `v2.3.0`。

---

## v2.2.3 (2026-12-21)

**紧急修复：托盘模式切换后双击与右键均失效 · Windows 双击模式不再弹右键菜单**

### 根因与修复
- **修复切换托盘「双击 / 右键」滑块后双击与右键全部失灵（`tray.rs`）**：
  - `tray-icon 0.19` 的 `TrayIconEvent::set_event_handler` 内部使用 `OnceCell`，仅第一次注册生效；此前 `v2.2.2` 每次切换滑块都销毁并重建 `AppTray`，导致全局回调永久停留在已丢弃的旧 `mpsc::Sender` 与旧模式上。
  - 重构为进程级**单一全局分发器**（`Once` + `AtomicU8` 模式 + `Mutex<Sender>`），切换模式仅原子更新状态与提示文字，显示/隐藏改用 `set_visible`，不再销毁重建托盘图标。
  - 导出 `wake_daemon_tray_loop()` 在修改配置后通过 `PostThreadMessageW` 毫秒级唤醒托盘循环实时生效。
- **Windows 下双击模式与右键模式均不挂载右键菜单**：
  - `双击` 模式：仅左键双击打开设置，右键无反应（不再弹出无用右键菜单）；
  - `右键` 模式：单击右键直接打开设置（无右键菜单）；
  - 发送文件与退出程序入口保留在设置中心顶部与底栏（Linux 端保留 `MenuEvent::receiver()` 菜单以兼容托盘图标显示要求）。
- **验证说明**：新增 `tray.rs` 3 项事件过滤与编码单测，`cargo test --workspace` **`51/51` 通过**。

---

## v2.2.2 (2026-12-21)

**原生 `wlanapi.dll` 加速 · 8 通道异步零拷贝提速 · 悬浮窗机型自适应 · 双模式球状发送界面 · 窗口位置记忆 · 托盘双击/右键滑块**

### 传输延迟与吞吐优化
- **原生 Windows `wlanapi.dll` 接入 P2P SoftAP（`transport/p2p_win.rs`）**：
  - 主路径直接调用 `WlanOpenHandle` / `WlanEnumInterfaces` / `WlanQueryInterface` / `WlanSetProfile` / `WlanConnect` / `WlanDisconnect` / `WlanDeleteProfile`，**消除 `cmd.exe` + `netsh.exe` 进程拉起开销，WPA2 密码全程仅驻留内存不落盘**；
  - 优先选用已连接无线网卡并校验 x64 ABI 结构体尺寸（`Guid=16`、`WlanInterfaceInfo=532`、`WlanInterfaceInfoList=540`、`WlanConnectionParameters=40`）；若 `WlanSetProfile` 返回异常码则记录 `code/reason` 并自动回退至隐藏 `netsh wlan`；
  - DHCP 轮询间隔缩短至 `20 ms`，未命中热点 `200 ms` 快速重试。
- **MiExpress AES-128-GCM 与读写管线全面提速**：
  - Release 配置对 `aes-gcm` / `aes` / `ghash` / `polyval` 启用 `opt-level = 3`；
  - 新增 `new_cipher`、`decode_tcp_in_place` 与 `tcp_packet_with_cipher`（复用轮密钥、原地加解密、单次分配，消除每分块 3 次 256 KB 拷贝与重复密钥扩展）；
  - TCP 收发缓冲提升至 **4 MB**（新增 `tune_tcp_stream_buffers` 覆盖入站连接），接收端 `mpsc::channel(64)`、`file.set_len` 预分配、顺序分块跳过 `seek`，发送端升级为 8 通道异步 `mpsc` 写入管线（`flush_lanes` 与 `send_eof` 均响应取消）；
  - 传输完成日志新增 `elapsed_ms` 与 `speed_mbs` 方便实测对比。

### 界面与交互升级
- **修复传输进度悬浮窗与剪贴板悬浮窗机型显示不全**：
  - 传输弹窗将方向与设备名拆分为自适应短胶囊（「发送」/「接收」）+ 完整设备名称；
  - 两类悬浮窗依据实际字形宽度（`ab_glyph` + 粗体余量）动态加宽（传输 `396–560 * s`，剪贴板 `404–580 * s`），并扩大双弹窗同时显示时的纵向间距（`110 * s → 128 * s`）与屏幕左/上边界钳制。
- **设置中心新增「发送文件」快捷入口卡片**：在「功能与设置」页顶部新增「发文件」按钮直接唤起发送窗口。
- **记忆设置与发送窗口位置**：持久化 `settings_window_pos` 与 `send_window_pos`，启动时按当前虚拟多屏范围钳制恢复；新增独立 `DaemonCommand::UpdateWindowPos` 与 `AppConfig::save_window_pos`，确保「设置」与「发送文件」两个进程并发运行或关闭时**互不覆盖配置与开关**。
- **托盘打开设置方式滑动切换（`双击` | `右键`）**：
  - 在设置中心「系统开关」新增分段滑块 `TrayOpenMode`：默认「双击」保留右键菜单；切为「右键」后**不挂载右键菜单，单击一次右键直达设置**；
  - 在设置中心底栏新增「退出程序」入口，避免右键直达模式下无法退出后台服务。
- **双模式发送界面 + 球状设备排列 + 2 秒完成覆盖层**：
  - 设备列表改为居中圆球排列（每行 3 个，自绘设备矢量图标、在线圆点与悬停光环，点击即发）；移除大块网卡模式卡片，改为底部极简小字提示；
  - Windows 右键 / 「发送到」唤起 `--send-ui <文件...>` 进入紧凑模式（仅显示当前文件名与设备球，无添加/清空控件）；从设置/托盘唤起进入完整模式（保留拖拽与添加文件/文件夹）；
  - 每次发送完成全窗口展示 **2 秒**大圆状态覆盖层（成功蓝色 `✓` / 失败红色 `✕`，即使关闭右下角悬浮窗也可正常触发），发送结束即清空待发队列（不误清 2 秒期间新传入的文件）；右键模式 2 秒后自动切换为可继续添加文件的完整模式，设置模式保持不变。
  - 新增 `--preview-step 6` 预览右键紧凑发送模式。

### 跨平台与三轮排查修复
- 修复 Linux `ubuntu-latest` CI 链接缺少 `-lxdo` 的问题（`ci-release.yml` 已补充 `libxdo-dev`，并同步更新 `README.md` 编译依赖）。
- 三轮审查修复：`ScrollArea` 内设备球滚动坐标基准偏移、多进程 `AppConfig` 位置与开关互相覆盖、`show_transfer_popup=false` 阻塞发送完成覆盖层、`Settings` 面板 `item_spacing.y` 导致底栏可能裁切、`ContextMenu` 进度条高度余量、`flush_lanes` 取消响应、`WlanSetProfile` 失败回退、`popup_win32` 重复局部变量与双弹窗间距、以及 `p2p_win.rs` 未使用导入警告。

### 验证说明
- `cargo test --workspace`：**48/48 通过**（`mi-core`: 28，`mi-hyperconnect`: 7，`mi-proto`: 13）。
- 实测性能：最快传输速度 **`50–60 MB/s`**；后台 `--daemon` 10 秒采样 **`22.20 MB` WS / `3.75 MB` Private WS / `4.79 MB` Commit / `0.31%` Avg CPU**。
- Windows + Linux 双平台 CI（`v2.2.2` / `main`）均构建通过。

---

## v2.2.1 (2026-12-21)

**彻底修复手机/平板 → 电脑 `36018` 连接失败（原生 Windows Wi-Fi Direct GC）· 统一 `MiSans` 字体与清晰悬浮窗**

### 根因与重大修复
- **彻底解决 `36018`（手机/平板无法向电脑发送文件）**：
  - 通过逐项 A/B 对照实测定位出 HyperOS CN 的真实要求：`PhysicalSync` 必须携带 `WifiCapabilities`（`0x00601840`），否则手机在认证完成 3–36 ms 后即拒绝发出 `ServiceRequest` 并返回 `36018`。
  - 补全 `crates/core/src/proximity.rs` 的 `WifiCapabilities` 编码，并新增原生纯 Rust Windows P2P 接入模块 `crates/core/src/transport/p2p_win.rs`：
    - 自动检测本机 Wi-Fi 网卡与硬件开关（无无线网卡的台式机保持纯 LAN 模式）；
    - 收到手机 `LinkUpgradeFrame::ServerAvailable`（如 5 GHz WPA2-PSK `DIRECT-...` SoftAP）后，通过隐藏 `netsh wlan` 临时接入 `192.168.49.x` 子网（**临时 XML 配置文件在 `add profile` 后立即删除，绝不落盘明文密码或打印日志**）；
    - 次链路 UDP/KCP 同样通过 `IP_UNICAST_IF` 绑定至 P2P 无线网卡，**全程不断开有线以太网**，并在传输结束/断开后自动删除临时配置、恢复原 Wi-Fi SSID；
    - 在 `discovery.rs` 排除临时 `192.168.49.0/24` P2P 子网，防止 mDNS 绑定或重复发现同一台手机产生冗余会话；
    - **双网卡与单 Wi-Fi 稳态保护**：双网卡电脑优先将主 LAN 会话绑定至非 WLAN 有线网卡，并在 `p2p_win` 执行 SoftAP 切换、直连传输及恢复原 Wi-Fi 期间（`is_p2p_busy()` / `LinkKind::Direct`）拦截 `NetworkChanged` 对活跃会话与接收任务的误取消；
    - **缩短 P2P 建连前等待**：并行读取原 SSID 与写入/导入临时配置，DHCP 轮询间隔由 `160 ms` 降至 `40 ms`；未命中热点时 `350 ms` 快速重试（已发起关联后 `2.5 s` 再重试，避免打断握手）。
  - **实机验证（手机 → 电脑）**：12.24 MB 文件经 8 通道 MiExpress TCP **`292 ms` 完成（约 `40 MB/s`）**，传完 3 秒自动恢复原 Wi-Fi。

### 界面与排版优化
- **统一优先加载 `MiSans` 字体**：主界面与原生悬浮窗优先加载系统 `MiSans-Regular.otf`（缺省自动回退 `Microsoft YaHei UI` / `NotoSansCJK`）。
- **彻底修复剪贴板与传输悬浮窗字体发虚、笔画粗细不均、圆角过大的问题**：
  - 改用纯 Rust `ab_glyph` 直接光栅化 `MiSans`（取代 GDI 遮罩/ClearType），并放大字号约 30%（正文/标题 `16 px`、标签/底栏 `13 px`）；
  - 外框圆角从 `20 px` 收敛至利落的 `12 px`（剪贴板内框 `8 px`）。

---

## v2.2.0 (2026-12-20)

**多设备同时在线 · 代理/TUN 物理网卡直连绕过 · 独立发送文件窗口 · 资源管理器右键与「发送到」菜单**

### 新增功能
- **多设备同时在线会话池**：将后台单设备 `active_session` 重构为多设备并行会话池（`BTreeMap<(Ipv4Addr, u16), ConnectedPeer>`），局域网内的手机、平板等多台小米设备可同时建立 Lyra 会话并同时在设备互传列表中看到电脑，解决“连了手机就看不到平板”的问题。
- **集中式跨设备剪贴板广播与中继**：改为单一系统剪贴板监听器（`GetClipboardSequenceNumber()`），电脑复制后自动广播至全部已连接设备；来自任意一台设备的文本/图片剪贴板会同步到电脑并无回声中继至其他在线设备（附带文本与图片哈希去重防抖）。
- **独立浅色「发送文件」窗口（`--send-ui`）**：支持拖拽文件/文件夹、多文件添加、文件夹递归展开（最多 500 个常规文件，跳过符号链接）、自绘手机/平板/电脑矢量图标、实时「已连接 / 已发现」状态徽章、发送进度条与失败一键解析日志。同时加入系统托盘右键菜单首项「发送文件...」以及设置页底栏入口。
- **Windows 资源管理器右键菜单与「发送到」自动集成**：
  - 第一层「发送到」：`%APPDATA%\Microsoft\Windows\SendTo\小米互联发送.lnk`（支持多选一次传入全部文件）。
  - 第二层经典菜单（「显示更多选项」）：`HKCU\Software\Classes\*\shell\MiHyperConnectLiteSend` 与 `Directory\shell\MiHyperConnectLiteSend`（标题「用小米互联发送」，使用纯 Win32 `advapi32` API 注册避免 `*` 通配符展开），并通过 IPC `pending_send_files` 队列把多选启动合并到同一个发送窗口，避免丢文件或弹多个窗口。
  - 在设置页「系统开关」卡片新增「右键菜单与「发送到」入口」开关（默认开启），并同步更新 `一键卸载还原.bat` 自动清理全部注册表项与快捷方式。
- **代理 / TUN 物理网卡直连绕过（`transport/net_bypass.rs`）**：
  - 在 Windows 上通过 `GetIpAddrTable` / `GetIfEntry` 精确识别并排除 TUN/PPP/环回/虚拟网卡（即使网卡被重命名），并在所有 LAN UDP/KCP 与 MiExpress TCP 出站套接字上设置 `IP_UNICAST_IF`（网络字节序），将局域网互传流量强制固定到物理网卡，开着 Clash / Mihomo / sing-box 等代理或 TUN 模式时也可直接走物理网卡直连（无需关闭系统代理）。
  - 扩展虚拟/代理网卡名称黑名单（`meta`、`sing-box`、`flclash`、`nekoray`、`verge`、`shadowsocks`、`surge`、`hiddify`、`vpn` 等），并将 RFC 2544 `198.18.0.0/15` 透明代理源 IP 纳入 AES-128-GCM 鉴权后的 MiExpress 入站白名单。
  - 添加 Windows `MIB_IPADDRROW`（24 B）与 `MIB_IFROW`（860 B）ABI 尺寸单元测试，并实机校验 `GetIpAddrTable` / `GetIfEntry` 返回值。

### 修复与优化
- **修复日志缓冲导致启动与短命令日志延迟落盘**：初始化 `last_flush` 并在 `INFO`/`WARN`/`ERROR` 行后立即刷新 `BufWriter`，确保 `daemon.log` 与设置页「解析日志」即时可见。
- **增强 `36018` / `LogicalSync` / `CertificateAuth` 可观测性**：入站 `LogicalSync` 回显对端 `timeout_ms` 与 `trust`，补充非敏感元数据日志，并在 `diagnostics.rs` 新增资源管理器入口状态与 `IP_UNICAST_IF` 物理网卡绕过提示。
- **桌面端打包增强**：新增 `发送文件.bat` 快捷启动脚本，优化 `WIN_H_SETTINGS` / `WIN_H_SEND` 留白与 `--preview-step 5` 发送窗口演示模式。

### 验证说明
- `cargo test --workspace`：**38/38 通过**（`mi-core`: 21，`mi-hyperconnect`: 6，`mi-proto`: 11）。
- 实机验证（Windows 11 x64，125% DPI）：`--daemon` 空载常驻 **`20.18 MB` WS / `2.67 MB` Private WS / `3.54 MB` Commit / `0.00%` Avg CPU**（10 秒采样）。

---

## v2.1.0 (2026-12-20)

**纯 Rust 原生跨平台版 · 零原厂依赖 · 清晰高 DPI 悬浮窗 · 内置日志诊断**

### 新增功能
- **设置页内置「解析日志 / 日志诊断与反馈」**：手动扫描本地 `daemon.log`（及轮转备份 `daemon.log.1`），自动识别 `36018`（MiShare P2P/LAN 冲突）、MiExpress 入/出站 TCP 超时、mDNS 组播异常、证书认证失败、代理 TUN 虚拟网卡、原版服务并发冲突及缺失防火墙规则，并给出原因与建议。支持**一键复制隐私脱敏后的 Markdown 反馈报告**（自动隐藏用户名、令牌、Cookie 与剪贴板内容）。
- **剪贴板同步悬浮窗显示真实内容**：支持多行自动换行文本预览（最多 3 行 / 140 字符 + 字数/行数统计）、图片缩略图预览（`52×52` 圆角 + 分辨率与大小）以及文件数量与文件名提示；传输悬浮窗与剪贴板提示支持独立点击关闭。
- **跨平台非 Windows Popup Stub 与 `--preview-step 4` 诊断弹窗演示模式**。

### 修复与优化
- **彻底修复后台悬浮窗模糊**：在进程启动入口启用 Windows `Per-Monitor V2` DPI 感知，并使用 `MonitorFromPoint` + `GetDpiForMonitor` 按真实显示器缩放渲染；将 `UpdateLayeredWindow` 上的 ClearType 子像素文字改为纯灰度 DIB 遮罩抗锯齿合成，消除彩边、发虚与透明孔洞。
- **修复剪贴板图片回声循环与状态错位**：收发双方共享图片哈希与 `GetClipboardSequenceNumber()` 去重，并在同步图片后重置上次文本缓存；避免连续复制相同内容时漏同步或回传。
- **修复 LAN KCP 空闲 20ms 轮询**：将 `LanLink::next_flush_delay()` 改为无锁原子提示驱动，消除与 `recv()` 持有互斥锁时的频繁唤醒，进一步降低后台空载 CPU 占用。
- **修复 Windows 日志轮转句柄占用**：在 `rename` 前显式 flush 并释放 `BufWriter<File>` 句柄，确保超过 5 MB 时正常轮转至 `daemon.log.1`。
- **修复 `pcmanager:miLyraShareTransfer` 协议细节与可观测性**：入站 `LogicalSync` 回复改为回显对端请求的 `trust`（不再强制将 `TRUST_MISHARE (48)` 降级为 `TRUST_PAIR (16)`），`NetworkDevice` 填写真实本机 `lan_ip`，并补充 `LogicalSync` / `ServiceRequest` / `peer_services` / `36018` 的清晰诊断日志；降低逐帧 `data frame` 日志级别至 `DEBUG`。
- **降低 mDNS 瞬时 goodbye 噪声**：当当前已建立 Lyra 会话的设备发出瞬时离开通知时保留连接态，避免频繁刷屏“离开/发现”。
- **修复日志诊断多项边界**：避免把传输字节数 `1000000` 误判为错误码 `1000000`；`daemon.ipc` 改用 `write_private_file_sync` 私有权限写入；扩展 `redact_kv` 覆盖更多分隔格式。

### 合规与发布细节
- 更新 `README.md` 为双语 NekoDrop 风格说明，明确标注非官方 / 个人开源 / 零原厂二进制 / 零官方 Logo 免责声明、与旧版 `v1.4.x` 边界、可复现内存基准脚本与 SHA-256 校验值。

---

## v2.0.0 (2026-12-20)
- **完全用纯 Rust 重写（`mi-proto` / `mi-core` / `mi-hyperconnect`）**：零小米原版二进制依赖、零 OpenSSL、零 FFmpeg、零 `.NET`，单个原生可执行文件跨 Windows 与 Linux。
- **进程分离架构**：`--daemon` 单实例常驻宿主（Tokio + 认证 loopback IPC + Win32 系统托盘双击唤起 + 原生大圆角悬浮窗），设置窗口关闭即释放全部 GPU 与中文字体内存。
- **性能优化**：常驻 `MdnsWatcher`、自适应 `ikcp_check`、SHA-256 与 8 通道 TCP 握手并行、256 KB 分块 + 1 MB TCP 缓冲、Windows 虚拟/代理网卡过滤。

## v1.4.2 及更早版本
- 旧版 C# / WinForms 轻量外壳（依赖官方原版 `MiPcContinuity.exe` 底层服务）。历史 Release 与源代码标签保留在仓库历史中供回溯。
