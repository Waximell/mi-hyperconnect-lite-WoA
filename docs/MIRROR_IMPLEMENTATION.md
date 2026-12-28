# 小米互联轻量版 — 妙享桌面（路线 A）实现方式与技术规格书

本文档记录 `mi-hyperconnect-lite` 复刻原版小米「妙享桌面（MiScreenShare / `libmirror.dll`）」的完整技术架构、协议实现、音视频解码渲染管线、生命周期与资源回收边界，供开发落地与第三方代码审查逐条核验。

---

## 1. 架构总览与路线选型（路线 A）

原版妙享桌面由 `MiScreenShare.exe` + `libmirror.dll` + `avcodec.dll`（FFmpeg 37.5 MB）+ `SDL2.dll` 组成，采用**控制面与媒体面双通道分离**架构：

1. **控制信令面（Lyra `com.xiaomi.mirror:cast`）**：
   - 通过已认证的 `Session::open_cast()` 复用或建立 `com.xiaomi.mirror:cast` SDK 加密通道；
   - 帧格式：`[type: u8][len: u32 LE][protobuf payload]`（上限 16 MiB，`mi-proto::messages::mirror`）；
   - 负责发起主屏/应用副屏请求（`ScreenCommand` / `AppCommand`）、接收 `ScreenUpdate`（含 `session_id`、`screen_id`、RTSP `port`、宽高、方向、音量支持等）、回复 `ScreenAck`、回传鼠标/滚轮（`TYPE_MOUSE`）、键盘/文本（`TYPE_INPUT`）、音量设置（`TYPE_VOLUME_SET`）以及关闭/销毁屏幕。
2. **媒体拉流面（WFD / Miracast over RTSP/1.0）**：
   - **不走 KCP**。收到 `ScreenUpdate { port > 0 }` 后，PC 作为 WFD Sink 连接手机 IP 的 `port`（走 `net_bypass::connect_tcp_bound` 绕过透明代理/TUN）；
   - 执行标准 WFD M1~M7 RTSP 握手（`OPTIONS` / `GET_PARAMETER` / `SET_PARAMETER` / `SETUP` / `PLAY` / `TEARDOWN`），协商明文流（`wfd_content_protection: none`、`wfd_content_SP_protection: 0 0 0 0 0 0 0 0`）、优先 `RTP/AVP/TCP;interleaved=0-1`（不支持时自动回退 `RTP/AVP/UDP;unicast;client_port=<rtp>-<rtcp>`）、视频 `H.264 (AVC)` / `H.265 (HEVC)`、音频 `AAC (mp4a-latm)` / `LPCM`、以及 `wfd_idr_request_capability: 1`；
   - 收到媒体流后经 **RTP 解包 → MPEG-TS 解复用（PAT → PMT → 视频/音频 PES 重组）** 输出带 PTS 时间戳的 Annex-B H.264/H.265 访问单元（AU）和 AAC/PCM 音频帧。
3. **解码与渲染面（路线 A：Windows 原生硬解与呈现，零 FFmpeg 体积暴涨）**：
   - **视频解码**：Windows 原生 **Media Foundation（`IMFTransform` / `CLSID_CMSH264DecoderMFT` + 可选 HEVC MFT）**，自动协商 `NV12` 输出格式；
   - **视频渲染**：独立 Win32 原生窗口（浅色模式原生标题栏 + 工具栏按钮）+ **Direct3D 11（`ID3D11Device` + `IDXGISwapChain` + NV12→BGRA 着色器/VideoProcessor 或 CPU 备选）**，支持手机横竖屏自动切换、等比缩放与高 DPI 感知；
   - **音频解码与播放**：Windows 原生 **Media Foundation AAC 解码 MFT（`CLSID_CMSAACDecMFT`）+ PCM 直通** → **WASAPI 共享模式（`IAudioClient` / `IAudioRenderClient`）** 实时输出；
   - **跨平台边界**：`crates/core/src/features/mirror/` 为 100% 纯 Rust 跨平台代码（Linux/Windows 均可编译与跑通单测）；Windows 媒体管线与投屏窗口封装在 `crates/app/src/mirror_win.rs`（`#[cfg(target_os = "windows")]`），非 Windows 平台给出清晰提示、零死代码告警。

---

## 2. Phase 1 精确实现范围（本轮交付边界）

为确保审查口径零歧义，明确区分 **Phase 1 已实现** 与 **Phase 2/3 后续规划**：

### Phase 1（本轮完整实现）
| 模块 | 文件路径 | 核心职责与实现细节 |
| :--- | :--- | :--- |
| **Cast 控制面会话** | `crates/core/src/features/mirror/mod.rs` | `MirrorSession::open(session)` 通过 `session.open_cast()` 建立 `com.xiaomi.mirror:cast` 通道，支持发起 `request_desktop()`、`ack_screen()`、`send_mouse()`、`send_key()`、`send_text()`、`set_volume()`、`close_screen()`、`destroy_screen()`，后台读循环用 `FrameDecoder` 解析 `ScreenUpdate` / `AudioFocusMsg` / `SimpleEventMsg` 并通过有界通道广播给播放器/UI |
| **WFD / RTSP Sink** | `crates/core/src/features/mirror/rtsp.rs` | 完整实现 WFD M1~M7 RTSP 状态机：`OPTIONS`（双向处理手机 `OPTIONS *` 与 `GET_PARAMETER` / `SET_PARAMETER` 回调）、`wfd_video_formats` / `wfd_audio_codecs` / `wfd_client_rtp_ports` / `wfd_content_protection` / `wfd_content_SP_protection` / `wfd_idr_request_capability` 应答、`SETUP`（TCP interleaved 优先，自动回退 UDP 双端口）、`PLAY`、`SET_PARAMETER` 心跳保活、`wfd_idr_request` 关键帧请求与 `TEARDOWN` 优雅关闭 |
| **RTP + MPEG-TS 解复用** | `crates/core/src/features/mirror/ts.rs` | 1. RTP 包头解析（V=2、Padding、Extension、CSRC、Marker、Seq、Timestamp）<br>2. 188 字节同步字 `0x47` 帧对齐与 resync<br>3. PAT (`PID 0x0000`) → PMT 动态发现视频 PID（`stream_type 0x1B` H.264 / `0x24` HEVC）与音频 PID（`0x0F` ADTS AAC / `0x11` LATM AAC / `0x83` LPCM）<br>4. PES 分片重组 + 33-bit PTS 解析，完整输出 `MediaSample::Video { codec, pts_90k, data }` 与 `MediaSample::Audio { codec, pts_90k, data }` |
| **Windows MF + D3D11 + WASAPI 投屏窗** | `crates/app/src/mirror_win.rs` | 1. 独立线程运行 Win32 投屏窗与 COM/MF 生命周期（`MFStartup` / `MFShutdown` RAII 守卫，不阻塞 egui 主线程与 tokio 运行时）<br>2. Media Foundation H.264/HEVC 解码器（接收 Annex-B 样本，输出 `NV12` 帧）<br>3. D3D11 渲染管线（`ID3D11Device` + `IDXGISwapChain` + NV12→BGRA 渲染，支持窗口 resize、旋转宽高比自适应）<br>4. MF AAC 解码器 + WASAPI 共享模式音频输出（支持静音切换与异常自动降级无声不断连）<br>5. 鼠标左/右键按下/移动/抬起/滚轮坐标映射到手机真实分辨率（`real_width × real_height`），键盘按键与 Unicode 文本输入通过 `TYPE_INPUT` 回传；关窗自动发 `Destroy` + RTSP `TEARDOWN` + 释放所有 COM/D3D/MF/WASAPI 句柄 |
| **Daemon / IPC / UI 接入** | `crates/app/src/daemon.rs`<br>`crates/app/src/ipc.rs`<br>`crates/app/src/ui.rs` | 1. 新增 `DaemonCommand::StartMirror { instance }`、`DaemonCommand::StopMirror` 及 `DaemonEvent::MirrorStateChanged`<br>2. 在设置页/设备弹窗的已连接手机行提供「妙享桌面」按钮，点击后经 daemon 启动 `MirrorSession` + 本地投屏窗口（单会话互斥，重开先优雅关闭旧会话）<br>3. 账号登出 / 会话断连 / `DaemonCommand::Shutdown` 时强制取消并关闭活跃投屏会话，零后台僵尸线程 |

### Phase 2 / Phase 3（明确不在本轮宣称范围内）
- 多开独立应用副屏（`AppCommandMsg` 多 `screen_id` 并发窗）
- Win32 `IMM32` 输入法候选框跟随
- 窗口内文件拖拽直传（`IDropTarget` / `TYPE_DRAG`）
- 笔记本触控板多指手势（`ProtoFinger`）
- 手机应用接力（`TYPE_RELAY_APP` / `TYPE_RECENT_APPS`）与通知交互

---

## 3. 并发、背压与资源清理约束（审查红线）

1. **零死锁 / 零阻塞主循环**：
   - `MirrorSession` 的控制面读写与 WFD RTSP 拉流运行在独立 tokio 任务中，由 `CancellationToken` / `watch::Sender<bool>` 统一取消；
   - Win32 投屏窗口 + MF 解码 + D3D11 渲染运行在独立 OS 线程，使用有界通道接收视频/音频样本（视频队列满时丢弃非关键帧或旧帧并触发 `wfd_idr_request`，绝不背压卡死 RTSP 读循环；音频队列满时丢弃最旧样本）。
2. **严格边界校验**：
   - RTSP 头部总长上限 16 KiB、单行上限 4 KiB、Content-Length 上限 64 KiB、TCP interleaved 载荷上限 1 MiB；
   - MPEG-TS 单个 PES 缓冲上限 4 MiB（超限丢弃当前帧并等待下一个 `PUSI`），防止畸形流 OOM；
   - `ScreenUpdate` 端口校验（`port > 0`）、宽高钳制（`1..=8192`），鼠标坐标严格钳制在 `[0, width]` / `[0, height]`。
3. **RAII 确定性释放**：
   - 所有 Win32/COM/MF/D3D11/WASAPI 资源均通过 Rust `Drop` 守卫释放；窗口关闭（`WM_CLOSE` / `WM_DESTROY`）、手机主动断开（`ScreenUpdate` 关闭或 RTSP EOF）、daemon 退出三条路径均能干净关闭控制面、RTSP 连接、解码线程与窗口线程。

---

## 4. 验证边界与测试清单

- **静态 + 单元测试覆盖（自动验证）**：
  - RTSP 请求/响应解析、M1~M7 状态机、TCP interleaved (`$`) 拆包与粘包、UDP Transport 响应解析、WFD 参数编解码；
  - MPEG-TS 188B resync、PAT/PMT 动态 PID 发现、H.264/HEVC/AAC PES 重组、33-bit PTS 计算、超限 PES 防护；
  - 鼠标坐标等比映射（竖屏/横屏/letterbox 黑边裁剪）与边界钳制；
  - `cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks`、`cargo test --workspace` 全通过。
- **待真机验证项**：
  - HyperOS 手机端弹窗授权 → `ScreenUpdate` 返回 RTSP 端口 → WFD TCP interleaved / UDP 握手成流；
  - Windows 10/11 真机 Media Foundation H.264/H.265 解码 + D3D11 渲染画质、帧率与延迟；
  - WASAPI 声音播放、旋转切换、鼠标点击滑动滚轮与键盘输入响应；
  - 关窗 / 手机断连 / 退出程序后进程与句柄零残留。
