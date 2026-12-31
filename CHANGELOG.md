# 更新日志

本项目所有值得注意的变更都记录在此文件。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [未发布]

### 新增（P5 Python 独立服务 HalfDuplexChunked，2026-12-31）

- **Python HTTP/1.1 分块双向流**（`src-tauri/src/tunnel/endpoints.rs`）：
  - `DswStandaloneHandler` 新增 `?op=duplex`：校验 token 与 `Transfer-Encoding: chunked`，
    确保常驻 daemon 后将响应头（`Transfer-Encoding: chunked`、`X-Accel-Buffering: no`）
    立即刷出；
  - `HttpChunkTransport` 将 puller 广播的每个 DoSword 帧写为 HTTP chunk；
    `read_chunked_frames` 解析客户端 chunked 请求体并 `q_write` 入队；
    复用 `ws_attach` / `ws_puller_loop` 的 daemon 单 puller 与 pending 缓冲；
  - `ping` 声明 `http_duplex:true`；`DSW_DISABLE_WS=1` 时同时隐藏 `websocket` 并禁用
    `?op=ws`，使客户端探测选择 `HalfDuplexChunked`；
  - 静态载荷断言增加 `HttpChunkTransport`/`handle_http_duplex`/`http_duplex`。
- **测试**：
  - 新增 `tunnel::webshell::tests::python_standalone_http_chunked_duplex_round_trip`：
    `DSW_DISABLE_WS=1` 的 Python 独立服务，验证探测字段与 HalfDuplexChunked 决策、
    会话建立、小载荷与 64 KiB 大载荷 Echo 往返、健康检查及 CGI 代理 C2 邮箱；
  - 后端 `dosword` 单测 374 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：PHP/JSP/ASPX 端点仍不提供 WebSocket 与 HTTP 分块双向流服务端；
  Python/Node 独立服务的 HalfDuplexChunked 暂不参与主动 Rollover 与 Mesh Relay；
  HTTP/2 双向流仍未实现。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Python 独立服务 WebSocket FullDuplex，2026-12-31）

- **Python 独立 HTTP/WS 服务**（`src-tauri/src/tunnel/endpoints.rs`）：
  - Python 端点新增 `python3 endpoint.py serve [port]` 模式（`DswStandaloneHandler` +
    `ThreadingHTTPServer`）：直连处理 `ping`（声明 `websocket:true`）、`probe_stream`，
    `?op=ws` 完成 RFC6455 握手后由 `ws_attach` / `ws_client_loop` 接入当前连接；
  - `ws_puller_loop` 以单 puller 连接常驻 daemon（`PULL <token> <cursor>`，
    `OK
` 后读取 outbox），按 24 字节帧头拆帧并通过 `ws_send_frame` 广播为二进制
    WS 消息；客户端二进制帧经 `q_write` 写入队列由 daemon 处理；无活动连接时帧进入
    pending 并在新连接 attach 时补发；旧连接延迟 1.5s 关闭支持 rollover reattach；
  - 其余 HTTP op（`push`/`pull`/`resolve`/`c2_*`/`start`/`stop`/`destroy` 等）
    通过子进程 CGI 代理复用 `main()` 实现；支持 `DSW_TLS_CERT`/`DSW_TLS_KEY` 切换
    HTTPS/WSS。
- **测试**：
  - 新增 `tunnel::webshell::tests::python_standalone_websocket_full_duplex_round_trip`：
    `python3 tunnel.py serve` 独立服务，验证 WebSocket 探测/Upgrade/FullDuplex、
    小载荷与 64 KiB 大载荷 Echo 往返、健康检查 `mode=full_duplex`，以及经 CGI 代理的
    C2 邮箱投递/拉取；
  - `payloads_embed_hash_and_not_placeholder` 增加 Python 模板 `DswStandaloneHandler`、
    `ws_puller_loop`、`serve_main` 静态断言；
  - 后端 `dosword` 单测 373 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：Python 独立服务提供 WebSocket FullDuplex，但不提供 HTTP 分块双向流；
  PHP/JSP/ASPX 仍不提供 WebSocket 服务端；HTTP/2 双向流仍未实现；Python 独立服务
  暂不支持 Mesh Relay 的 WS Upgrade 转发（普通 HTTP op 经 CGI 代理仍可走 Mesh）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 JSP 端点 JVM 静态持久状态，2026-12-31）

- **JSP 跨 pull 窗口持久化**（`src-tauri/src/tunnel/endpoints.rs`、`src-tauri/src/tunnel/webshell.rs`）：
  - JSP 模板新增 `DswPersistState` / `PERSIST_LOCK` / `PERSIST_GEN` 静态状态：
    跨 HTTP 请求保留 `streams`、`outbox`、`outBase`、`inbuf` 与目标 `SocketChannel`；
  - `?op=start` 重置静态状态并返回 `{ok:true,persistent:true,fresh:true}`；
    `?op=pull&cursor=N` 校验游标（越界回 409 `DAEMON_CURSOR_ERR`）、裁剪已确认
    outbox，并在窗口结束/网络断开时保留流与未确认帧供下次续传；
  - `?op=destroy` 关闭静态流并清理 outbox/队列/邮箱；JVM 重启状态丢失时由游标
    错误触发客户端 `INSTANCE_LOST`；
  - 修复 JSP `openTarget` 使用 `new Socket().getChannel()` 恒为 null 的缺陷，改为
    `SocketChannel.open()` + 阻塞 connect + 非阻塞读写；
  - `deploy_runtime_carrier` 将 JSP 纳入可常驻运行时（DualChannel 与 ShortPoll 分支
    均尝试 `ensure_persistent`），ASPX 保持非持久每 pull 窗口模式。
- **测试**：
  - 新增 `endpoints::tests::jsp_template_persistent_state_resumes_stream_across_pull_windows`：
    JSP 夹具 `ensure_persistent` 后第一窗口收 OPEN_OK，第二窗口送 DATA 收 `one`，
    第三窗口送 DATA 收 `two` 与 HALF_CLOSE，验证静态流/outbox/游标跨请求续传；
  - `payloads_embed_hash_and_not_placeholder` 增加 JSP 模板 `dswPersistentLoop`
    与 `persistent:true` 断言；
  - 后端 `dosword` 单测 372 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：JSP 状态仅在同一 JVM 的 JSP Servlet 类静态字段内有效（容器重启即丢失）；
  多实例部署需依赖 LB 亲和或 Mesh；ASPX 仍未实现常驻状态；JSP 真实 Tomcat/Jetty
  容器与 ASPX IIS 容器仍未验证。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 JSP 模板 Java Servlet 语义夹具执行验证，2026-12-31）

- **JSP 可执行夹具**（新增 `scripts/jsp-harness/DswJspHarness.java`）：
  - 将 JSP 页面指令导入、`<%! %>` 声明与 `<% %>` 脚本片段转换为普通 Java 类，
    借助 JDK 编译器 API 运行时编译；
  - 使用 JDK `HttpServer` + `HttpServletRequest`/`HttpServletResponse` 动态代理
    （含 `ServletInputStream`/`ServletOutputStream` 最小实现）执行 JSP 端点逻辑，
    覆盖 header/parameter/inputStream/outputStream/status/header 等模板使用的方法；
  - 支持 `java.io.tmpdir` 隔离节点状态与 `DSW_MESH_*` 环境变量配置。
- **测试**：
  - 新增 `endpoints::tests::jsp_template_executes_c2_mailbox_through_java_harness`：
    验证 JSP ping、空消息拒绝、二进制消息投递 id=1、拉取/清空、再次投递 id=2；
  - 新增 `endpoints::tests::jsp_template_mesh_relay_forwards_to_owner_via_java_harness`：
    两个隔离 JSP 夹具节点 A/B，经 B 以 `X-DSW-Mesh-Node: a` 转发 POST 到 A，
    校验 owner 响应头与 A 邮箱数据、伪造签名 403 `MESH_AUTH_FAIL`、未知 owner
    502 `MESH_PEER_UNAVAILABLE`；
  - 后端 `dosword` 单测 371 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：该夹具是 Java Servlet API 语义执行环境，不是 Tomcat/Jetty 容器；
  JSP 的真实 Servlet 容器与 ASPX 的 IIS 容器仍需后续验证；ASPX 仍仅静态校验。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 WebSocket / HTTP 分块流支持上游 SOCKS5 代理，2026-12-31）

- **SOCKS5 原始连接握手**（`src-tauri/src/tunnel/ws.rs`、`src-tauri/src/tunnel/http_stream.rs`）：
  - `WsConfig` 代理配置升级为 `ProxyConfig::{Http, Socks5}`：支持
    `socks5://` / `socks5h://`（默认端口 1080，可选 URL 用户名密码）；
  - 新增 `connect_socks5_proxy`：RFC 1928 方法协商（无认证 `0x00` / 用户名密码
    `0x02` + RFC 1929 子协商）、CONNECT 命令（IPv4/IPv6/域名地址类型，域名目标
    由代理解析）、回复地址解析与错误映射，作用于 WS Upgrade 与 HTTP 分块双向流；
  - `https://` 等仍不支持的代理方案保持回退 HTTP 载体。
- **测试**：
  - 新增 `Socks5Proxy` 夹具（`test_util.rs`）：支持无认证/用户名密码认证、
    CONNECT 与双向中继；
  - 新增 `node_standalone_websocket_full_duplex_through_socks5_proxy`（带凭据，验证
    错误凭据失败与正确凭据 WS FullDuplex 往返）与
    `node_standalone_http_chunked_duplex_through_socks5_proxy`（`socks5h://` 无认证，
    验证 HalfDuplexChunked 往返）；
  - 更新 `ws_config_parses_http_proxy_and_disables_for_other_schemes` 覆盖 SOCKS5
    配置解析与 `https://` 代理回退；
  - 后端 `dosword` 单测 369 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：代理协议仅支持 `http://` CONNECT 与 `socks5://`/`socks5h://`；
  `https://` 代理本身及 socks4 等仍回退 HTTP 载体；HTTP 分块流暂不参与主动
  Rollover 与 Mesh Relay。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 WebSocket / HTTP 分块流经上游 HTTP 代理 CONNECT，2026-12-31）

- **原始连接代理支持**（`src-tauri/src/tunnel/ws.rs`、`src-tauri/src/tunnel/http_stream.rs`、
  `src-tauri/src/tunnel/test_util.rs`）：
  - `WsConfig` 解析 `AppSettings.proxy` 中的 `http://`（含无 scheme 简写）代理为
    `HttpProxyConfig`（host/port/可选 Basic `Proxy-Authorization`），`socks5://`
    等其它方案保持 `allowed=false` 回退 HTTP 载体；
  - 新增 `connect_target` / `connect_http_proxy`：对目标 TCP 连接发送
    `CONNECT host:port HTTP/1.1` 并校验 200 响应（握手超时/拒绝返回明确错误），
    WS Upgrade 与 HTTP 分块双向流（`?op=duplex`）复用同一 CONNECT 隧道；
  - WebSocket / HTTP 分块双向流仍复用既有 TLS/自定义 CA 与 `LbAffinity` 捕获逻辑。
- **测试**：
  - 新增 `ConnectProxy` 夹具（`test_util.rs`）：支持普通 HTTP 正向代理（reqwest
    ping/probe_stream）与 CONNECT 隧道，可选 Basic 鉴权；
  - 新增 `node_standalone_websocket_full_duplex_through_connect_proxy`：验证错误代理
    密码探测失败、正确代理下 WS Upgrade 探测 → FullDuplex → 会话建立 → Echo 往返
    与健康检查；
  - 新增 `node_standalone_http_chunked_duplex_through_connect_proxy`：验证 WS 禁用时
    经 CONNECT 代理探测 HTTP 分块双向流 → HalfDuplexChunked → Echo 往返与健康检查；
  - 新增 `ws::tests::ws_config_parses_http_proxy_and_disables_for_other_schemes`；
  - 后端 `dosword` 单测 367 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：仅支持 `http://` 代理（含 Basic 鉴权）与 TCP CONNECT；`socks5://`、
  `https://` 代理本身等其它方案继续回退 HTTP 载体；HTTP 分块流暂不参与主动
  Rollover 与 Mesh Relay。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 HTTP/1.1 分块双向流 HalfDuplexChunked，2026-12-31）

- **HTTP 分块双向流载体**（`src-tauri/src/tunnel/http_stream.rs`、`src-tauri/src/tunnel/ws.rs`、
  `src-tauri/src/tunnel/carrier.rs`、`src-tauri/src/tunnel/webshell.rs`、`src-tauri/src/tunnel/endpoints.rs`、
  `src-tauri/src/tunnel/mod.rs`、`src/api.ts`）：
  - 新增 `HttpDuplexSession`：对 Node 独立 HTTP/HTTPS 服务发起 `POST ?op=duplex`
    （`Transfer-Encoding: chunked`），上行持续分块写 DoSword 帧，下行解析 chunked
    响应并逐帧投递；复用 `ws.rs` 的 TCP/TLS/自定义 CA 与 `LbAffinity` 亲和/失联检测；
  - Node 独立服务新增 `HttpTunnelSession` 与 `?op=duplex` 路由：复用 WS 的流状态机，
    逐帧 `res.write` chunked 响应，支持同 token 在 grace 期 reattach、`destroy` 清理
    会话；`ping` 声明 `http_duplex`，支持 `DSW_DISABLE_WS=1` 关闭 WebSocket 探测与 Upgrade；
  - `probe()` 在 WS 不可用时读取 `ping.http_duplex` 并实际建立一次 `?op=duplex` 握手，
    结合 `probe_stream` 设置 `request_streaming`/`chunked_response_flush`；
    `select_carrier` 仅在请求体可流式发送、分块响应可实时 flush 且未缓冲时选择
    `HalfDuplexChunked`（仅响应可 flush 仍走 `DualChannel`）；
  - `PhpCarrierClient` 新增 `enable_half_duplex_chunked`/`is_half_duplex_chunked`，
    `push_frames`/`pull_stream`/`stop_pull`/`destroy`/`rebind` 接入；部署与重绑在
    该模式下自动建立会话，失败清除能力回退 `DualChannel`；`CarrierHealth` 新增
    `half_duplex_chunked`/`halfDuplexChunked`，`mode` 可为 `half_duplex_chunked`。
- **测试**：
  - 新增 `tunnel::webshell::tests::node_standalone_http_chunked_duplex_round_trip`：
    Node 独立服务 `DSW_DISABLE_WS=1`，验证探测字段与 `HalfDuplexChunked` 决策、
    会话建立、小载荷与 120 KiB 大载荷 Echo 往返及健康检查；
  - 静态断言 Node 模板含 `HttpTunnelSession`/`handleHttpDuplex`/`http_duplex`/`DSW_DISABLE_WS`；
  - `carrier::tests::carrier_fallback_order_is_respected` 增加仅响应可 flush 仍走
    `DualChannel` 的断言；
  - 后端 `dosword` 单测 364 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：仅 Node 独立 HTTP/HTTPS 服务提供 `?op=duplex`（CGI 与 PHP/JSP/ASPX/Python
  端点不支持）；不支持上游代理与 Mesh Relay；HTTP 分块流暂不参与主动 Connection
  Rollover；HTTP/2 双向流仍未实现。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 统一一次性操作自动重绑策略，2026-12-31）

- **通道级默认自动重绑 + 单次覆盖**（`src-tauri/src/tunnel/webshell.rs`、`src-tauri/src/tunnel/mod.rs`、
  `src-tauri/src/commands.rs`、`src/api.ts`）：
  - `PhpCarrierClient` 新增 `auto_rebind` 开关与 `run_with_auto_rebind` 统一执行器：
    单次事务、C2 邮箱投递/拉取/清空、`resolve_host` 在 `INSTANCE_LOST` 时按策略
    重绑一次并重试；
  - `TunnelOpenRequest` 新增 `auto_rebind: Option<bool>`（TS `autoRebind`，默认 false），
    `open_tunnel_with_carrier_sync` 部署后写入客户端默认策略；`CarrierHealth`/TS 新增
    `auto_rebind`/`autoRebind` 可观测字段；
  - 单次覆盖：`tunnel_c2_mailbox_put/get/clear` 新增可选 `auto_rebind`（`None` 跟随
    通道默认、`true` 强制开启、`false` 强制关闭，TS `autoRebind` 已接线）；
    `tunnel::forward_once_with_policy` 与 `tunnel_forward_once` 的 `autoRebind` 改为
    `Option<bool>` 语义（`Some(false)` 可关闭通道默认），`tunnel_forward_once` 保持
    兼容并且 `transact_with_auto_rebind` 仍强制开启；
  - 策略网关参数与审计补充 `auto_rebind` / `autoRebind`；`pull_loop` 驱动的
    SOCKS5 / C2 中继继续使用各自 `autoRebind` 选项（旧逻辑流不跨实例恢复）。
- **测试**：
  - 新增 `tunnel::webshell::tests::client_auto_rebind_policy_recovers_c2_mailbox_and_allows_override`：
    DriftProxy 切节点并销毁旧 daemon 触发 `INSTANCE_LOST`；单次 `Some(false)` 覆盖强制
    关闭自动重绑并返回 `INSTANCE_LOST`（`rebinds=0`）；通道默认策略开启后
    `c2_mailbox_put` 自动重绑到 pod-2 并投递成功，`get/clear` 正常，健康检查
    `autoRebind=true/healthy=true/instanceLost=None/rebinds>=1`；
  - 后端 `dosword` 单测 363 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：自动重绑会重试整个一次性操作，对非幂等操作可能重复投递；仅对
  `INSTANCE_LOST` 或已记录失联诊断触发一次，不无限重试；旧逻辑流仍不可跨实例恢复；
  `ping` / `probe` / `push_frames` / `pull_stream` 不隐式重绑。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 WSS 严格 TLS 校验与自定义 CA 信任，2026-12-31）

- **自定义 CA 信任链**（`crates/dosword-sdk/src/domain.rs`、`src-tauri/src/protocol/transport.rs`、
  `src-tauri/src/tunnel/ws.rs`、`src-tauri/src/commands.rs`、`dosword-cli`、`src/views/SettingsView.tsx`）：
  - `AppSettings` 新增 `tls_ca_file: Option<String>`（TS `tlsCaFile`，默认 `null`）：
    严格 TLS 校验开启时追加信任的 PEM CA 证书包（可含多个 CA），与公开根证书共同作为信任锚；
  - `protocol::transport::load_ca_pem_file` / `load_extra_ca_der` 统一解析 PEM CA：
    HTTP blocking/async reqwest 客户端（`add_root_certificate`）与 WSS rustls
    `RootCertStore`（`add_parsable_certificates`）共用；缺失文件、空证书、非法证书均报错
    （HTTP 客户端在 CA 失效时回退内置根并输出警告；WSS 直接返回明确错误）；
  - `update_settings` 落盘前校验 CA 文件可读且包含至少一个 PEM 证书并规范化空白；
    CLI 新增 `--tls-ca-file <PEM>` 运行期覆盖；设置页安全门禁新增 CA 文件路径输入框。
- **测试**：
  - 新增 `tunnel::webshell::tests::node_standalone_wss_strict_tls_with_custom_ca`：
    openssl 生成测试 CA 与签发证书，Node 独立 HTTPS/WSS 服务在 `tls_verify=true` 且无 CA
    时探测失败，配置 `tls_ca_file` 后 HTTPS 探测、WSS Upgrade、FullDuplex Echo 往返与健康
    检查全部通过；
  - 新增 `protocol::transport::tests::load_ca_pem_file_rejects_missing_and_empty_files`；
  - 后端 `dosword` 单测 362 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：真实公网 CA 站点仍未做自动化外网测试；CA 文件属于本机路径，仅在开启
  `tls_verify` 时参与信任锚；HTTP 客户端在运行期 CA 文件被删除/损坏时回退内置根证书并写
  警告，WSS 则失败并提示具体原因。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Python/Node daemon BIND 队列满背压对齐，2026-12-31）

- **Node daemon BIND overflow FIFO**（`src-tauri/src/tunnel/endpoints.rs`）：
  - BIND stream 新增有界 `overflow` 队列（上限 64）：pending 队列满时新连接暂停
    (`conn.pause()`) 后进入 overflow，不立即关闭也不进入候选池；
  - 候选槽位释放（REJECT、候选超时清理、候选对端断开）时 `bindAdmitOverflow`
    按 FIFO 晋升挂起连接并分配下一个 `cid`、重置入队时间后呈现；ACCEPT/stream 清理
    时销毁全部 overflow 连接；超过 64 条才直接关闭新连接；
  - Python daemon 继续使用监听 socket 内核 backlog 背压，无需改动。
- **测试**：
  - 新增 `socks5::tests::socks5_bind_queue_full_backpressures_for_python_and_node_daemons`：
    Python / Node 真实 CGI daemon 上以原始 Mux 客户端（`maxPendingPeers=1`）验证
    peer2 在队列满时保持打开，REJECT cid1 后 peer1 关闭、peer2 晋升为 cid2 并完成
    ACCEPT 后双向数据桥接；
  - 后端 `dosword` 单测 360 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：Node BIND 的 overflow FIFO 是应用层模拟，并非真正暂停内核 accept；
  超过 64 条洪泛连接仍会被关闭；Python/PHP 使用内核 backlog。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 单次转发自动重绑，2026-12-31）

- **单次事务自动重绑**（`tunnel/webshell.rs` + `tunnel/mod.rs` + `commands.rs` + `src/api.ts`）：
  - `PhpCarrierClient::transact_with_auto_rebind`：`transact` 因 `INSTANCE_LOST` 失败
    （或已记录失联诊断）时调用一次 `rebind()` 并重试整个事务；其他错误原样返回；
  - `tunnel::forward_once_with_options(..., auto_rebind)` 在 `tunnel.forward` 策略门禁
    内按开关选择普通/自动重绑事务；原 `forward_once` 保持默认不重绑；
  - Tauri `tunnel_forward_once` 新增 `auto_rebind: Option<bool>`，TS
    `tunnelForwardOnce` 第 5 参数 `autoRebind` 已接线；默认 false，显式 opt-in 时
    可能对非幂等目标重复投递输入（已文档标注）。
- **测试**：
  - 新增 `webshell::tests::transact_with_auto_rebind_recovers_after_instance_lost`：
    DriftProxy 切节点触发 INSTANCE_LOST、销毁旧 daemon 模拟状态丢失后，
    `transact_with_auto_rebind` 重绑并成功完成 EchoTarget 往返，健康检查
    `healthy=true`/`instanceLost=None`/`rebinds>=1`/亲和 pod-2；
  - 后端 `dosword` 单测 359 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：仅 `tunnel_forward_once` 支持 opt-in 自动重绑；`transact` 默认仍返回
  `INSTANCE_LOST`；重试会重新发送全部输入，非幂等目标需调用方确认；C2 邮箱等其余
  一次性消费方默认不自动重试。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Mesh Relay 控制面策略门禁，2026-12-31）

- **客户端默认关闭 + 策略网关**（`tunnel/lb.rs`、`tunnel/webshell.rs`、`tunnel/mod.rs`、`commands.rs`、`policy/mod.rs`、`src/api.ts`）：
  - `LbAffinity` 新增 `mesh_enabled` 原子开关（默认 false）：未开启时完全忽略响应头
    `X-DSW-Mesh-Node`（不捕获、不参与身份 pin、不回带）；开启后恢复正常捕获/回带，
    关闭后 `header_pairs` 不再输出该头；
  - `PhpCarrierClient` 新增 `set_mesh_relay_enabled` / `mesh_relay_enabled`；
  - `TunnelOpenRequest` 新增 `mesh_relay: Option<bool>`（TS `meshRelay`，默认 false）：
    `meshRelay=true` 时 `open_tunnel_with_carrier_sync` 先经 `policy::run` 执行
    `tunnel.mesh_relay`（L2，NetworkEgress，记账/审计），放行后部署载体并设置客户端
    Mesh 开关；`policy::KNOWN_OPS` 新增 `tunnel.mesh_relay`；
  - 仍为双重 opt-in：控制面策略放行 + 目标侧 `DSW_MESH_NODE`/`DSW_MESH_CONFIG`
    配置；Mesh Relay 端到端测试显式断言客户端默认关闭并启用开关后运行。
- **测试**：
  - 新增 `lb::tests::mesh_owner_header_is_gated_by_policy_switch`：默认关闭时忽略
    `X-DSW-Mesh-Node` 且不回带；开启后捕获并回带 `pod-a`；再次关闭后停止回带；
  - 既有 PHP/Python/Node Mesh 端到端测试增加默认关闭断言与显式开启；
  - 稳定既有 `socks5_progressive_backoff_and_global_threshold_lockout` 测试的
    客户端先返回竞态（等待服务端记录失败计数/审计后关闭连接再解锁校验）；
  - 后端 `dosword` 单测 358 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：策略门禁控制的是 DoSword 客户端是否启用 Mesh owner 头捕获/回带；目标侧
  端点仍由 `DSW_MESH_*` 环境配置独立启用；JSP/ASPX 仍仅模板与静态校验。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Mesh Relay 扩展至 JSP / ASPX 端点，2026-12-31）

- **JSP / ASPX 端点 Mesh Relay**（`src-tauri/src/tunnel/endpoints.rs`）：
  - 两个模板均读取 `DSW_MESH_NODE` / `DSW_MESH_CONFIG`（regex 解析 `{secret, peers}`），
    响应头带 `X-DSW-Mesh-Node`；非 owner 以 `X-DSW-Mesh-From`/`Ts`/`Sig`
    （`HMAC-SHA256(secret, method\npath?query\nts\nfrom)`）转发到 peer 内部 URL，
    peer 校验签名与 ±300s 时间窗；失败/不可达返回 403 `MESH_AUTH_FAIL` / 502
    `MESH_PEER_UNAVAILABLE`（带本节点 `X-DSW-Mesh-Node`）；
  - JSP 使用 `HttpURLConnection`（HTTP/1.0 流式读取上游）与
    `ServletOutputStream` 回写；ASPX 使用 `HttpWebRequest`（`HttpVersion.Version10`）
    与 `Response.OutputStream` 回写；均过滤 hop-by-hop 响应头；
  - JSP 辅助方法通过 Java 25 单文件模式编译检查；ASPX 因无容器/编译器仅完成静态
    结构校验。
- **测试**：
  - 扩展 `endpoints::tests::payloads_embed_hash_and_not_placeholder`：断言 JSP/ASPX/
    Python/Node 模板均含 `X-DSW-Mesh-Node`、`MESH_AUTH_FAIL`、
    `MESH_PEER_UNAVAILABLE` 与各自转发入口（`dswMeshForward` / `DswMeshForward` /
    `mesh_forward` / `meshForward`）；
  - 后端 `dosword` 单测 357 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：JSP/ASPX 未在真实 Servlet/IIS 容器端到端执行；Mesh Relay 仍默认关闭、
  依赖目标侧配置，无控制面策略网关开关；转发链路为 HTTP + HMAC 请求签名，未提供
  mTLS/隧道加密。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 WSS 端到端与 Node 独立 HTTPS/WSS 服务，2026-12-31）

- **Node 独立服务 HTTPS/WSS 模式**（`src-tauri/src/tunnel/endpoints.rs`）：
  - `runServer` 支持环境变量 `DSW_TLS_CERT` / `DSW_TLS_KEY` 指定证书与私钥，
    两者均配置时使用 `https.createServer({cert, key}, handler)`，否则保持
    `http.createServer`；WebSocket `upgrade` 事件与既有 `handleWsUpgrade` 共用
    （TLS socket 上完成 RFC 6455 握手与多流转发）；
  - 客户端既有 `wss://`/`https://` 支持（rustls，`tls_verify` 遵循设置）通过真实
    TLS 服务完成端到端验证，无需额外客户端改动。
- **测试**：
  - 新增 `webshell::tests::node_standalone_wss_full_duplex_round_trip`：
    openssl 生成自签名证书，Node 独立服务以 TLS 模式启动；`AppSettings {
    tls_verify: false }` 下探测 HTTPS 端点成功并协商 FullDuplex，建立 WSS 会话后
    完成小载荷与 160 KiB 大载荷 `transact` 往返，健康检查
    `mode=full_duplex/ws_closed=false`；
  - 后端 `dosword` 单测 357 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：WSS 端到端测试使用自签名证书与 `tls_verify=false`，未在真实公网 CA
  证书链上验证默认 `tls_verify=true` 校验路径；PHP/JSP/ASPX/Python 端点仍不提供 WS
  服务端；Node HTTPS/WSS 仅适用于独立运行模式（CGI 模式沿用外部 Web 服务器 TLS）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Mesh Relay 扩展至 Python / Node 端点，2026-12-31）

- **Python / Node 端点 Mesh Relay**（`src-tauri/src/tunnel/endpoints.rs`）：
  - 两个模板均支持 `DSW_MESH_NODE` + `DSW_MESH_CONFIG`（`{secret, peers}`）配置，
    响应头带 `X-DSW-Mesh-Node`；当请求携带 `X-DSW-Mesh-Node` 且与自身不一致时，以
    `X-DSW-Mesh-From`/`Ts`/`Sig`（`HMAC-SHA256(secret, method\npath?query\nts\nfrom)`）
    转发到 `peers[owner]` 内部 URL；peer 校验签名与 ±300s 时间窗（失败 403
    `MESH_AUTH_FAIL`）；
  - Python：原始 socket（支持 http/https）读取上游响应，过滤 hop-by-hop 头，支持
    chunked 解码与流式 stdout 回写；peer 不可达 502 `MESH_PEER_UNAVAILABLE` 并带自身
    `X-DSW-Mesh-Node`；
  - Node：`net`/`tls` 原始连接转发，`cgiOut`/`httpOut` 新增 `rawStart` 输出转发头，
    `handle` 增加 `requestUri`/`reqHeaders` 参数以支持 HMAC 校验与转发（兼容 CGI 与
    独立 HTTP 服务）；本地响应由 `out.meshNode` 自动附加 `X-DSW-Mesh-Node`；
  - PHP 既有实现保持不变，JSP/ASPX 仍未接入 Mesh Relay。
- **测试**：
  - 新增 `webshell::tests::mesh_relay_forwards_for_python_and_node_endpoints`：
    Python 与 Node 真实 CGI 端点各自建立两个独立 `TMPDIR`/Mesh 配置 Pod +
    `RoundRobinProxy`，验证 owner 固定、probe_stream 经 Pod B 转发保持流式、常驻
    start、强制 pull 转发、transact 往返、daemon 仅在 owner Pod A 且双 Pod 均命中；
  - 测试夹具 `CgiServer::start_with_env` 支持注入 TMPDIR / Mesh 环境变量；
  - 后端 `dosword` 单测 356 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：Mesh Relay 目前覆盖 PHP / Python / Node 端点，JSP / ASPX 尚未接入；默认
  关闭，依赖目标侧配置；无控制面策略网关开关；转发链路为 HTTP + HMAC 请求签名，
  未提供 mTLS/隧道加密。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 跨 Pod Mesh Relay（PHP 端点），2026-12-31）

- **PHP 端点 Mesh Relay 转发**（`src-tauri/src/tunnel/webshell.rs` + `tunnel/lb.rs`）：
  - 目标侧通过 `DSW_MESH_NODE` 与 `DSW_MESH_CONFIG` JSON（`{secret, peers}`）显式开启，
    默认关闭；每个响应带 `X-DSW-Mesh-Node: <self>`；客户端 `LbAffinity` 新增捕获
    `X-DSW-Mesh-Node` 并作为路由头回带，固定首个响应节点为 owner；
  - 非 owner 收到 `X-DSW-Mesh-Node != self` 时，把方法/路径+查询/请求体转发到
    `peers[owner]` 内部 URL，并附带 `X-DSW-Mesh-From` / `X-DSW-Mesh-Ts` /
    `X-DSW-Mesh-Sig = HMAC-SHA256(secret, method\npath?query\nts\nfrom)`；
  - peer 校验签名与 ±300s 时间窗（失败 403 `MESH_AUTH_FAIL`）；响应过滤 hop-by-hop
    头，支持 chunked 解码与 `stream_select` 非阻塞流式回写（probe_stream / pull
    保持实时 flush）；peer 不可达返回 502 `MESH_PEER_UNAVAILABLE` 并带本 Pod
    `X-DSW-Mesh-Node`（触发客户端 `INSTANCE_LOST` 漂移检测）。
- **测试**：
  - 新增 `webshell::tests::mesh_relay_forwards_non_owner_requests_to_owner_pod`：
    两个独立 `TMPDIR` PHP Pod + `RoundRobinProxy`（无粘性轮询，HTTP/1.1 流式）；
    ping 命中 Pod A 固定 owner，probe_stream 命中 Pod B 经 HMAC 转发到 Pod A 且
    保持流式；强制 pull 经 Pod B 转发、transact 往返成功，daemon 仅存在于 owner
    Pod A；代理统计确认双 Pod 均被命中；
  - 测试夹具新增 `RoundRobinProxy`（支持强制下一请求到 B 与命中统计），
    `PhpServer::start_with_env` 支持注入 Mesh 环境变量；
  - 后端 `dosword` 单测 355 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：仅 PHP 端点实现 Mesh Relay 转发（Python/Node/JSP/ASPX 未接入）；默认关闭，
  依赖目标侧环境配置；无控制面策略网关开关；转发链路为 HTTP + HMAC 请求签名，
  未提供 mTLS/隧道加密；要求各 Pod 均可访问同路径端点并配置内部 peer URL。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Python/Node 常驻 daemon BIND，2026-12-31）

- **Python / Node daemon 支持 `bind:` 伪流**（`src-tauri/src/tunnel/endpoints.rs`）：
  - Python daemon：解析 `bind:<host>:<port>|<maxPendingPeers>|<candidateTimeoutMs>`，
    非阻塞监听 + pending 队列，队列满从 select 读集合移除监听 socket 形成内核 backlog
    背压；候选超时清理与自动推进；`tag=1/2` 控制记录处理 ACCEPT/REJECT，接受后关闭
    监听并关闭其余候选、切换为对端 socket 双向桥接；资源由
    `close_stream_entry` 统一释放；
  - Node daemon：`net.createServer` 监听 + pending Map、候选超时清理与自动推进、
    `bindRecord`/`bindPresent` 生成控制记录；ACCEPT 后关闭 server、销毁其余候选、
    恢复暂停的对端 socket 并桥接；队列满时关闭多余新连接（不做内核 backlog 背压）；
    `streamPumpBind` 按 `sendWindow` 打包控制/桥接 DATA 帧；
  - 两个 daemon 的 BIND 伪流随常驻 `streams` 跨 pull 窗口保留，客户端 SOCKS5 BIND
    候选队列/期望对端/CIDR/端口范围/候选超时/idle 超时逻辑无需改动即可工作。
- **测试**：
  - 新增 `socks5::tests::socks5_bind_works_with_python_and_node_daemons`：Python /
    Node 真实 CGI 端点启用 daemon 后，SOCKS5 BIND 首应答返回目标侧监听地址，对端
    连入后第二应答成功并双向桥接 `from-client`/`from-peer`，静默 700ms 跨 pull 窗口后
    同一 BIND 连接继续收发 `after-window`/`after-peer`；
  - 后端 `dosword` 单测 354 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：BIND 仅在 Python/Node 常驻 daemon 模式可用（无 daemon 回退与 JSP/ASPX
  仍返回 `rep=0x07`）；Node BIND 队列满时直接关闭多余新连接，不模拟 PHP/Python 的
  内核 accept backlog 背压；候选超时由 daemon 清理，BIND 空闲超时仍由客户端控制。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Python/Node 常驻 daemon UDP ASSOCIATE，2026-12-31）

- **Python / Node daemon 支持 `udp:` 伪流**（`src-tauri/src/tunnel/endpoints.rs`）：
  - Python daemon：OPEN 目标以 `udp:` 开头时通过 `socket.getaddrinfo(..., SOCK_DGRAM)`
    创建并 connect 非阻塞 UDP socket；DATA 载荷按 4 字节大端长度前缀切分数据报并
    `send()` 到目标；目标可读时 `recv(65536)` 并加 4 字节长度前缀放入 `emit` 缓冲，
    按 `send_window` 打包为 DATA 帧（单报上限 65507、emit 上限 262144）；
  - Node daemon：`dgram.createSocket("udp4"/"udp6")` + `connect()`，`message` 事件
    加长度前缀写入 `emit`，`streamPumpUdp` 按 `sendWindow` 打包 DATA 帧；DATA 载荷按
    长度前缀切分后 `sock.send()`；`closeStreamSocket` 统一处理 TCP destroy / UDP close；
  - 两个 daemon 的 UDP 伪流随常驻 `streams` 跨 pull 窗口保留，SOCKS5 现有
    `udpIdleTimeoutSecs` / `udpTargetIdleTimeoutSecs` / `udpMaxTargets` 与策略复检
    逻辑无需改动即可工作；BIND 仍仅 PHP daemon 支持。
- **测试**：
  - 新增 `socks5::tests::socks5_udp_associate_works_with_python_and_node_daemons`：
    Python / Node 真实 CGI 端点启用 daemon 后，SOCKS5 UDP ASSOCIATE（window 500ms）
    完成 `udp_exchange`，静默 700ms 跨窗口后同一关联第二枚数据报仍正确回显；
  - 后端 `dosword` 单测 353 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：UDP ASSOCIATE 仅在 Python/Node 常驻 daemon 模式可用（无 daemon 回退与
  JSP/ASPX 仍不支持 `udp:`）；BIND 仍仅 PHP daemon 支持，非 PHP 端点 BIND 回
  `rep=0x07`；UDP 数据报大小上限 65507，超限/发送失败按 RESET 处理。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Node 端点常驻 daemon，2026-12-31）

- **Node 常驻 daemon**（`src-tauri/src/tunnel/endpoints.rs` + `webshell.rs`）：
  - Node 端点 `?op=start` 通过 `child_process.spawn(process.execPath, [__filename,
    "daemon", QUEUE], { detached: true, stdio: "ignore" })` 启动独立进程，写入
    `.daemon` JSON（pid/port/token，0600）；控制协议 `PING <token>` /
    `PULL <token> <cursor>` 与单活动 puller；
  - daemon 维护常驻 `streams`（net.Socket 目标、seq、收发窗口、输出队列）与 outbox
    Buffer 绝对字节游标，`PULL` 校验 stale/ahead 并按 cursor 裁剪剩余缓冲，pull
    窗口结束/puller 断开不销毁目标流；`?op=pull` 在 `.daemon` 存在时转发到 daemon
    流式回写，不可达回 503 `DAEMON_UNAVAILABLE`、游标错误回 409
    `DAEMON_CURSOR_ERR`（映射 INSTANCE_LOST）；
  - `destroy` 写 `.daemon.stop` 等待退出并清理 `.daemon*`、队列/停止/邮箱与锁目录；
    daemon 空载 300s 自退；CGI 与独立 HTTP 服务共用 `handle`；
  - `deploy_runtime_carrier` 对 Node 在 DualChannel / ShortPoll 路径尝试
    `ensure_persistent`，Node 端点启用 daemon 后可跨 pull 窗口保持 TCP 流；仍仅支持
    TCP 流（UDP/BIND 未支持）。
- **测试**：
  - `deploy_node_endpoint_round_trip_through_cgi` 更新为断言 `persistent=true`；
  - 新增 `webshell::tests::node_endpoint_persistent_daemon_keeps_socks_stream_across_windows`
    （真实 Node CGI + SOCKS5，window 500ms，静默 900ms 跨窗口后同一 SOCKS 连接继续
    收发，健康检查 persistent=true，destroy 清理 `.daemon`）；
  - `endpoints::tests::payloads_embed_hash_and_not_placeholder` 区分 Python/Node
    daemon 启动标记与 JSP/ASPX 非持久 start 响应；
  - 后端 `dosword` 单测 352 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：Node daemon 仅支持 TCP 流（SOCKS5 `UDP ASSOCIATE`/`BIND` 仍回
  `rep=0x07`），依赖 `node` 可执行与子进程启动权限；JSP/ASPX 仍为非持久每 pull
  窗口模式；daemon 状态位于目标机临时目录，多 Pod 本地状态不共享。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 Python 端点常驻 daemon，2026-12-31）

- **Python 常驻 CLI daemon**（`src-tauri/src/tunnel/endpoints.rs` + `webshell.rs`）：
  - Python 端点 `?op=start` 通过 `subprocess.Popen(start_new_session=True)` 启动
    `python3 endpoint daemon <base>` 独立进程，写入 `.daemon` JSON（pid/port/token，
    0600）；支持 `PING <token>` / `PULL <token> <cursor>` 控制协议与单活动 puller；
  - daemon 维护常驻 `streams`（目标 socket、seq、收发窗口、输出缓冲）与 outbox
    绝对字节游标，`PULL` 校验 stale/ahead 并按 cursor 裁剪，pull 窗口结束/连接断开
    不销毁目标流；`?op=pull` 在 `.daemon` 存在时转发到 daemon 流式回写，不可达回
    503 `DAEMON_UNAVAILABLE`、游标错误回 409 `DAEMON_CURSOR_ERR`（映射 INSTANCE_LOST）；
  - `destroy` 写 `.daemon.stop` 等待退出并清理 `.daemon*`、队列/停止与邮箱文件；
    daemon 空载 300s 自退；
  - `deploy_runtime_carrier` 对 Python 在 DualChannel / ShortPoll 路径尝试
    `ensure_persistent`，Python 端点启用 daemon 后可跨 pull 窗口保持 TCP 流（SOCKS5 /
    C2 中继）；仍仅支持 TCP 流（UDP/BIND 未支持）。
- **测试**：
  - `deploy_python_endpoint_round_trip_through_cgi` 更新为断言 `persistent=true`，
    小载荷与 300 KiB 大载荷经 daemon 往返通过；
  - 新增 `webshell::tests::python_endpoint_persistent_daemon_keeps_socks_stream_across_windows`
    （真实 Python CGI + SOCKS5，window 500ms，静默 900ms 跨窗口后同一 SOCKS 连接
    继续收发，健康检查 persistent=true，destroy 清理 `.daemon`）；
  - `endpoints::tests::payloads_embed_hash_and_not_placeholder` 区分 Python daemon
    启动标记与 JSP/ASPX/Node 非持久 start 响应；
  - 后端 `dosword` 单测 351 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：Python daemon 仅支持 TCP 流（SOCKS5 `UDP ASSOCIATE`/`BIND` 仍回
  `rep=0x07`），依赖 `python3` 可执行与子进程启动权限；JSP/ASPX/Node 仍为非持久每
  pull 窗口模式；daemon 状态位于目标机临时目录，多 Pod 本地状态不共享。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 LB 失联自动重绑选项，2026-12-31）

- **自动重绑触发**（`tunnel/socks5.rs` + `commands.rs` + `src/api.ts`）：
  - `Socks5Options` 与 `TransparentRelayOptions` 新增 `auto_rebind`（默认 `false`，
    保持原有 `INSTANCE_LOST` fail-fast）；Tauri `tunnel_socks_start` /
    `tunnel_c2_relay_start` 新增 `auto_rebind: Option<bool>`，策略网关参数同步记录，
    TS `TunnelSocksStartOptions.autoRebind` 与 `tunnelC2RelayStart` 选项已接线；
  - 共享 `pull_loop` 检测到 `INSTANCE_LOST` 时先递增 generation、重置 `MuxEngine`、
    关闭全部本地路由并置 pump closed；开启 `auto_rebind` 时调用 `client.rebind()`，
    成功则恢复 pump 与引擎、清零失败计数并继续拉取（监听器保持运行，新 SOCKS5 /
    透明中继连接可直连新实例）；重绑失败或期间收到停止信号则关闭 pump 并停止监听。
- **测试夹具**：
  - `DriftProxy::start_with_failover(a, b)` 支持 `/__switch` 同时切换上游端口与
    node-B/pod-2 标记；`PhpServer::start_with_tmpdir` 支持独立 `TMPDIR` 模拟不同 Pod
    的本地 daemon 状态；
  - 新增 `socks5::tests::socks_auto_rebind_recovers_after_instance_lost`：双 PHP Pod
    场景下旧 SOCKS 流关闭、自动重绑到 Pod B 新 daemon，新 SOCKS 流完成回显，健康检查
    `rebinds>=1`/`instanceLost=None`/亲和 pod-2；默认关闭场景仍由既有测试覆盖；
  - 后端 `dosword` 单测 350 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：自动重绑为可选一次性尝试，旧逻辑流始终关闭；要求新实例仍可访问同路径
  端点（及可启动 daemon/WS），否则关闭监听；单次 `transact` / `forward_once` 消费方
  不自动重绑；仍不实现跨 Pod Mesh Relay 与无标记静默漂移检测。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 载体重绑与新实例重建，2026-12-31）

- **载体显式重绑**（`tunnel/webshell.rs` + `tunnel/lb.rs` + `commands.rs` + `policy/mod.rs` + `lib.rs` + `src/api.ts`）：
  - `LbAffinity::reset()` 清空全部粘性 Cookie / 路由头 / 身份 pin / 失联诊断；
  - `PhpCarrierClient::rebind()` 关闭旧 WebSocket 会话、重置 `short_poll` /
    `persistent` / `cursor` / `pull_stop` 并清空 LB 状态后，重新 `probe` 与
    `select_carrier` 协商：FullDuplex 建立新 WS 会话（失败降级 HTTP）、ShortPoll
    要求常驻 daemon、其余模式尝试 `ensure_persistent`（PHP 新实例 daemon 不存在时
    以 fresh 启动）；返回 `CarrierRebindReport { probe, decision, persistent,
    fullDuplex, shortPoll, affinity, metrics }`；
  - `CarrierMetrics` 新增 `rebinds` 计数并在健康快照返回；
  - 新增 Tauri 命令 `tunnel_carrier_rebind(tunnelId)`（策略网关
    `tunnel.carrier_rebind` L2，经 `policy::run` 记账/审计）与前端
    `tunnelCarrierRebind` / `CarrierRebindReport` 类型。
- **测试**：
  - 新增 `webshell::tests::rebind_after_instance_lost_recovers_on_new_lb_node`
    （DriftProxy 切节点 → INSTANCE_LOST → destroy 模拟状态丢失 → rebind 固定
    pod-2/node-B、重新拉起 daemon 并完成 transact）；
  - 新增 `webshell::tests::rebind_resets_websocket_session_from_lost_state`
    （Node WS 端点 FullDuplex 失联后 rebind 重建 WS 会话并 transact 成功）；
  - 扩展 `lb::tests` 验证 `LbAffinity::reset()` 清空标记后可固定新节点身份；
  - 后端 `dosword` 单测 349 项通过，前端 76 项通过，IPC 契约 118 前端调用 / 135 后端命令。
- **边界**：`rebind` 会重置载体现有状态，应在逻辑流已清理后使用；重绑要求新实例
  仍可访问同路径端点（`tunnel_open` 部署的载体文件在新实例存在），否则需重新部署
  载体/新建隧道；当前为显式命令，不自动触发重绑。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 C2 邮箱扩展至 JSP / ASPX / Python / Node，2026-12-30）

- **多运行时 C2 邮箱 ops**（`src-tauri/src/tunnel/endpoints.rs`）：
  - Python 模板新增 `?op=c2_put/c2_get/c2_clear`：`fcntl.flock` 锁 + JSON 邮箱文件 +
    `os.replace` 原子替换，沿用 64 条 / 1MiB / 单条 256KiB / TTL 300s / 单调 id 语义；
  - Node 模板新增同名 ops：复用 `withLock` 目录锁 + JSON 邮箱 + 临时文件重命名，
    支持 CGI 与独立 HTTP 服务（含 WebSocket 服务同一 `handle`）；
  - JSP 模板新增同名 ops：JVM 级 `MAILLOCK` 同步 + 行式记录邮箱（`next` 行 +
    `id|ts|base64`）+ 临时文件替换；
  - ASPX 模板新增同名 ops：`DswMailLock` + 同样行式记录邮箱与临时文件替换；
  - 五种运行时 `destroy` 均清理 `.mailbox` / `.mailbox.tmp` / `.mailbox.lock`
    （PHP 既有行为，其余模板补齐）；客户端 `PhpCarrierClient::c2_mailbox_*` 与
    Tauri `tunnel_c2_mailbox_*` 无需改动，自动适配各运行时。
- **测试**：
  - 新增 `webshell::tests::c2_mailbox_supports_python_and_node_cgi_runtimes`：
    Python / Node 真实 CGI 端点空与超限消息拒绝、二进制消息 Base64 往返、id 1/2、
    `get(0,10)`/`get(1,10)` 过滤与 `nextId=2`、`clear` 后 id 单调递增到 3；
  - 扩展 `endpoints::tests::payloads_embed_hash_and_not_placeholder`：四种模板均含
    `c2_put/c2_get/c2_clear`、空/超限错误文本与 `MAX_MESSAGE` 上限；
  - 后端 `dosword` 单测 347 项通过，前端 76 项通过，IPC 契约 117 前端调用 / 134 后端命令。
- **边界**：Python / Node 已通过真实 CGI 端到端验证；JSP / ASPX 仅完成模板与静态
  载荷校验，尚未在真实 Servlet / IIS 容器运行；JSP / ASPX 使用 JVM / AppDomain 级锁，
  跨进程并发写入的原子性弱于 PHP/Python 的文件锁（真实容器验证时需复核）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 LB 节点失联感知与 INSTANCE_LOST，2026-12-30）

- **节点身份漂移检测**（`tunnel/lb.rs` + `tunnel/webshell.rs` + `tunnel/ws.rs`）：
  - `LbAffinity` 首次捕获路由响应头与稳定节点 Cookie（SERVERID / ROUTEID / STICKY* /
    affinity* / BIGipServer* / NSC_* / route* / ingress*）作为节点身份 pin，排除
    PHPSESSID / JSESSIONID / ASPNETSESSIONID / connect.sid 等会话 Cookie 与轮转的
    AWSALB；后续同标记值变化生成结构化 `LbInstanceLost { marker, previous, current }`
    与 `INSTANCE_LOST: ...` 错误文本（`LbInstanceLost::as_error`、`is_instance_lost_error`）；
  - PHP `pull` 返回 503 `DAEMON_UNAVAILABLE` / 409 `DAEMON_CURSOR_ERR` 映射为
    `daemon:unavailable` / `daemon:cursor_mismatch` 失联诊断；
  - HTTP 响应与 WebSocket 101 握手均检查漂移；`CarrierHealth` 新增 `instance_lost`
    （TS `CarrierHealth.instanceLost`）并在 `tunnel_carrier_health` 返回；
  - 失联后 `ping` / `push_frames` / `pull_stream` / `resolve_host` / C2 邮箱 /
    `probe_stream` / `ensure_persistent` / `transact` 全部快速失败，`stop_pull` /
    `destroy` 仍尽力清理；新增 `PhpCarrierClient::{instance_lost, clear_instance_lost}`。
- **上层逻辑流快速清理**（`tunnel/socks5.rs` `pull_loop`）：
  - SOCKS5 与透明 C2 中继共享的 `pull_loop` 检测到 `INSTANCE_LOST`（或载体已记录
    instanceLost）时立即标记 pump closed、向全部路由发送 `Closed` 并停止监听，不进入
    失败计数/退避重试；本地 SOCKS TCP 连接随之下发 EOF/关闭。
- **测试**：
  - 新增 `lb::tests::detects_node_identity_drift_and_ignores_session_cookies`；
  - 新增 `ws::tests::handshake_reports_instance_lost_on_route_drift`；
  - 新增 `webshell::tests::lb_instance_lost_fails_fast_after_node_drift`（`DriftProxy`
    模拟 LB 节点从 node-A/pod-1 漂移到 node-B/pod-2，验证健康检查/快速失败/清除）；
  - 新增 `webshell::tests::daemon_unavailable_maps_to_instance_lost`（503
    `DAEMON_UNAVAILABLE` → INSTANCE_LOST）；
  - 新增 `socks5::tests::socks_instance_lost_fast_fails_and_closes_logical_streams`
    （真实 PHP daemon + DriftProxy + SOCKS5，本地连接快速关闭且不再重试 pull）；
  - 测试夹具新增 `DriftProxy`；后端 `dosword` 单测 346 项通过，前端 76 项通过，
    IPC 契约 117 前端调用 / 134 后端命令。
- **边界**：失联判定依赖响应中的路由头/节点 Cookie 身份标记或 PHP daemon 503/409；
  若 LB 剥离全部身份标记并静默路由到新 Pod（新 Pod 无 `.daemon` 时 PHP 回退无状态
  pull），载体无法区分；未实现跨 Pod 节点映射/内部转发（Mesh Relay），也不自动
  重建/重绑新实例，需重新部署载体/新建隧道（或显式清除诊断后重新探测）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 主动 Connection Rollover，2026-12-30）

- **常驻 HTTP 载体主动轮换**（`tunnel/webshell.rs` + `tunnel/mod.rs` + `commands.rs` + `src/api.ts`）：
  - 新增 `DEFAULT_ROLLOVER_INTERVAL_MS=5000`、`MIN_ROLLOVER_INTERVAL_MS=200` 与
    `PhpCarrierClient::{set_rollover_interval_ms, rollover_interval_ms}`：0 关闭，
    非 0 钳制到 200ms–30000ms；`CarrierHealth` 新增 `rollover_interval_ms` 并在
    `tunnel_carrier_health` 返回；前端 `CarrierHealth` 同步 `rolloverIntervalMs`；
  - `TunnelOpenRequest` 新增 `carrier_rollover_ms`（TS `carrierRolloverMs`），
    `tunnel_open` 部署载体后应用该间隔；
  - `pull_stream` 对常驻 DualChannel 模式按 `rollover_interval_ms` 切分
    `pull_http_once` 窗口，每个窗口带 `Connection: close` 强制建立独立 TCP/TLS
    连接；PHP daemon outbox 绝对游标与目标 socket 保持不变，单条逻辑流跨多次底层
    连接切换不中断，成功窗口计入 `metrics.rollovers`；`rollover_interval_ms >= max_ms`
    时不做额外切分。
- **WebSocket FullDuplex 主动轮换**（`tunnel/ws.rs` + `tunnel/endpoints.rs` + `webshell.rs`）：
  - `WsSession` 新增 `age()` 与 `rollover()`：发起新的 `?op=ws` Upgrade 握手，I/O
    线程通过 swap 通道切换底层流；`swapping` 标志在握手期间暂停向旧连接排空上行
    队列，切换前短暂排空旧连接已到达帧，上下行 mpsc 通道保持不变；
    `recv_frames` 返回回调是否请求停止，`begin_pull` 显式重置停止标记；
  - `PhpCarrierClient::pull_stream` 的 WS 分支按 200ms 片段循环检查轮换时机，
    轮换失败保留旧连接并计入失败，成功计入 `rollovers`；
  - Node 端点新增 `WsTunnelSession` / `WS_SESSIONS` 会话表：按 token 跨 Upgrade
    保留流表与隧道帧解析缓冲，新 socket 接管后延迟关闭旧 socket；异常断线保留
    60s 等待重连，`destroy` 清理全部 WS 会话与流。
- **测试**：
  - 新增 `webshell::tests::persistent_http_proactive_rollover_opens_fresh_tcp_connections`
    （真实 PHP 常驻载体 + TCP 连接计数代理验证每个 200ms 窗口新建独立连接，950ms
    拉取观测到 ≥4 条新连接、`rollovers >= 3`）；
  - 新增 `webshell::tests::node_websocket_proactive_rollover_preserves_active_stream`
    （Node 独立 WS 端点 + 700ms 延迟回显目标，200ms 轮换下活动流完整返回且
    `rollovers >= 1`、`wsClosed=false`）；
  - 新增 `socks5::tests::proactive_carrier_rollover_preserves_socks_stream`
    （真实 PHP daemon + 本地 SOCKS5，静默 900ms 跨多次底层轮换后同一逻辑连接继续
    收发，`pullWindows >= 3`、`rollovers >= 2`）；
  - 后端 `dosword` 单测 341 项通过，前端 76 项通过，IPC 契约 117 前端调用 / 134 后端命令。
- **边界**：常驻 HTTP 主动 Rollover 仅 PHP daemon（DualChannel）生效，非 PHP 端点无常驻
  状态仍按每 pull 窗口重建；ShortPoll 已有 300ms 短轮询不额外切分；WebSocket 主动轮换
  仅 Node 独立端点提供服务端会话恢复，`wss://` 已接入 rustls 但测试仅覆盖 `ws://`；
  WS 切换在消息边界排空旧连接已到达帧，不提供跨连接 TCP 级重传，HTTP 常驻模式由 daemon
  outbox 游标重放保证不丢不重。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13-Go重构评估与架构落地路线.md`。

### 新增（P5 载体健康检查与 Rollover 统计，2026-12-30）

- **载体统计与健康检查**（`tunnel/webshell.rs` + `commands.rs` + `src/api.ts`）：
  - `PhpCarrierClient` 新增 `CarrierMetrics`/`CarrierMetricsSnapshot`：统计请求数、失败数、
    连续失败数、`pull` 窗口数、常驻载体后续窗口的轮换计数（`rollovers`）与最近延迟；
    `push_frames`（HTTP/WS）、`ping` 与 `pull_http_once` 成功/失败均更新计数，
    `pull_http_once` 在常驻模式的后续窗口递增 rollover；
  - 新增 `CarrierHealth` 与 `PhpCarrierClient::health_check()`：实测 ping 延迟，返回
    `healthy`（ping 成功 && 连续失败 < 3 && WS 未关闭）、`mode`
    （`dual_channel`/`short_poll`/`full_duplex`）、`persistent`、WebSocket 是否关闭、
    LB 亲和快照、统计快照、错误与检查时间；
  - 新增 Tauri 命令 `tunnel_carrier_health(tunnelId)` 与前端 `tunnelCarrierHealth` 封装。
- **测试**：
  - 新增 `webshell::tests::carrier_health_tracks_rollovers_and_failures`（真实 PHP 载体：
    初始健康检查、两次 transact 后 `pullWindows >= 2`/`rollovers >= 1`/`failures=0`，
    不可达端点 `healthy=false` 且失败计数递增）；
  - 扩展 LB 亲和测试与 Node WebSocket 测试对健康快照（亲和、`full_duplex`、`wsClosed`）的断言；
  - 后端 `dosword` 单测 338 项通过，前端 76 项通过，IPC 契约 117 前端调用 / 134 后端命令。
- **边界**：当前仅统计既有 pull 窗口/短轮询的底层连接切换，未实现按代理最大存活时间
  提前平滑切换的主动 Connection Rollover；WebSocket 会话关闭后健康检查标为不健康但不自动重连。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 C2 中继与 LB 亲和，2026-12-30）

- **LB 亲和锁定**（新增 `src-tauri/src/tunnel/lb.rs`）：
  - `LbAffinity` 捕获 HTTP 响应与 WebSocket 101 握手响应中的粘性 Cookie（JSESSIONID /
    SERVERID / AWSALB(CORS) / INGRESSCOOKIE / ROUTEID / BIGipServer* / NSC_* 等，最多
    32 条）与路由响应头（`X-LB-Route` / `X-Route` / `X-Server-Id` / `X-Backend*` /
    `X-Upstream` / `X-Affinity` / `X-DSW-Route`，最多 8 条）；
  - `PhpCarrierClient` 改用不启用 reqwest 内置 cookie store 的 HTTP 客户端
    （`transport::build_client_without_cookie_store`），所有载体请求（ping / resolve /
    probe_stream / push / pull / start / stop / destroy / C2 邮箱）与 WebSocket Upgrade
    均通过 `LbAffinity` 显式回带 Cookie 与路由 Header；新增 `lb_affinity()` 快照；
  - WebSocket 握手新增 `affinity: &LbAffinity` 参数，回带亲和头并捕获 101 响应头。
- **C2 邮箱（Mailbox）**：
  - PHP 端点新增 `?op=c2_put` / `c2_get` / `c2_clear`：文件邮箱 + `flock` 串行化 +
    临时文件 `rename` 原子替换；上限 64 条 / 总计 1MiB / 单条 256KiB，TTL 300s，
    单调递增 id 且清空/清理后不回退；
  - `PhpCarrierClient::{c2_mailbox_put, c2_mailbox_get, c2_mailbox_clear}` 与
    `tunnel::c2::{C2MailboxMessage, C2MailboxBatch, parse_host_port}`；
  - Tauri 命令 `tunnel_c2_mailbox_put/get/clear`（策略网关 `tunnel.c2_mailbox_*` L2）
    与 `src/api.ts` 的 `tunnelC2Mailbox*` 封装。
- **C2 透明 TCP 中继（Passthrough）**：
  - `socks5::TransparentTcpRelay` / `TransparentRelayOptions`：本地回环监听 → 固定目标
    透明 TCP 双向桥接（复用共享 `MuxEngine` pump / `pull_loop` / `bridge_stream`）；
    启动前经 `TargetGuard`（云元数据/链路本地 + 可选 CIDR）与目标侧域名全 IP 复检；
    单连接空闲超时默认 300s；与本地 SOCKS5 入口 / `tunnel_forward_once` 互斥；
  - Tauri 命令 `tunnel_c2_relay_start/stop/list`（策略门禁 `tunnel.c2_relay_start` L2，
    审计 `tunnel.c2.relay_start/stop`），隧道关闭/TTL 回收时自动停止全部 C2 中继；
  - `AppState` 新增 `tunnel_c2` 注册表；`policy` 新增 4 个 tunnel.c2_* OpSpec；
    `src/api.ts` 新增 `tunnelC2Relay*` 封装；`c2::stop_c2_relays_for_tunnel`。
- **测试**：
  - 新增 `lb::tests::captures_only_sticky_cookies_and_route_headers`、
    `cookie_capacity_is_bounded`；
  - 新增 `webshell::tests::lb_affinity_cookie_and_route_header_are_pinned`（`StickyProxy`
    强制 Cookie + 路由头，部署 + transact 成功且 missing=0）；
  - 新增 `webshell::tests::c2_mailbox_round_trip_and_monotonic_ids`；
  - 新增 `webshell::tests::transparent_c2_relay_bridges_fixed_target_and_blocks_metadata`；
  - 新增 `c2::tests::parses_host_port_and_rejects_bad_targets`；测试夹具新增 `StickyProxy`；
  - 后端 `dosword` 单测 337 项通过，前端 76 项通过；`pnpm check` / `lint` /
    `check:ipc`（116 前端调用 / 133 后端命令）通过。
- **边界**：LB 亲和仅锁定粘性 Cookie 与路由 Header，不实现跨 Pod Mesh Relay 或专用
  INSTANCE_LOST 节点失联错误；C2 邮箱仅 PHP 端点支持；C2 透明中继为固定目标单流
  透传，无邮箱模式监听器（邮箱通过命令/API 收发）；WebSocket 通道在配置上游代理时
  不启用。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 WebSocket FullDuplex 与 ShortPoll 降级，2026-12-30）

- **WebSocket FullDuplex 载体**（新增 `src-tauri/src/tunnel/ws.rs` + `PhpCarrierClient` 集成）：
  - 同步 RFC 6455 客户端：`?op=ws` + `X-DSW-Tunnel-Token` Upgrade，内置 SHA-1 校验
    `Sec-WebSocket-Accept`，支持 `ws://` / `wss://`（rustls，`tls_verify` 遵循设置）；
  - 独立 I/O 线程读写解耦：写路径 mpsc 队列，读路径 20ms 超时轮询解析二进制/续帧/
    掩码控制帧（ping 自动回 pong、close 清理），完整隧道帧派发到通道；
  - `PhpCarrierClient::probe` 在 `ping` 声明 `websocket:true` 时实际发起一次 Upgrade
    验证（配置上游代理时跳过）；`enable_full_duplex()` 后 `push_frames` 将一批帧编码为
    一条二进制 WS 消息、`pull_stream` 按 `max_ms` 窗口消费下行帧，`stop_pull` 通过
    `pull_stop` 唤醒而不关闭连接；
  - Node 独立端点（`node endpoint.js [port]`）新增 `upgrade` 处理：鉴权、握手、WS 分帧，
    并以与 HTTP pull 相同的 TCP 多流状态机双向转发；ping 在独立模式声明
    `websocket:true`，CGI 模式不声明；其它运行时/无 WS 端点回退 HTTP 载体。
- **ShortPoll 降级**：
  - `deploy_runtime_carrier` 在 `select_carrier` 得 ShortPoll 时尝试启用常驻端点
    （目前仅 PHP daemon），成功则 `client.set_short_poll(true)` 并保留 ShortPoll
    决策；非持久端点删除端点并明确拒绝；
  - `pull_stream` 在 ShortPoll 模式以 `SHORT_POLL_WINDOW_MS=300ms` 循环执行短 `pull`
    （每次携带 daemon outbox 游标续传，受 `max_ms` 总窗口与 `pull_stop` 控制），
    上行仍走短 POST `push`，可穿透强制缓冲反代并保持目标连接；
  - `PhpCarrierClient` 新增 `is_full_duplex()` / `is_short_poll()` /
    `set_short_poll()` / `enable_full_duplex()`。
- **测试与依赖**：
  - 依赖新增 `rustls`（ring/std/tls12）与 `webpki-roots`（复用现有 Cargo.lock 中
    reqwest 已引入的版本/缓存）；
  - 新增 `ws::tests::rfc6455_accept_vector_and_sha1` 与
    `extracts_fragmented_and_control_frames`；
  - 新增 `webshell::tests::node_standalone_websocket_full_duplex_round_trip`
    （Node 独立端点真实 WS：probe Upgrade → FullDuplex → 小载荷 + 200 KiB 往返）；
  - 新增 `webshell::tests::php_buffered_proxy_falls_back_to_short_poll_with_persistent_daemon`
    （`BufferingProxy` + PHP daemon：probe 判定缓冲 → ShortPoll → 两次 transact）；
  - 新增测试夹具 `BufferingProxy`（强制缓冲响应反代）；
  - 后端 `dosword` 单测 331 项通过，前端 76 项通过（未改动）。
- **边界**：WebSocket 服务端仅 Node 独立端点实现，PHP/JSP/ASPX/Python 端点仍走 HTTP
  （配置上游代理时不尝试 WS）；`wss://` 已接入 rustls 但测试仅覆盖 `ws://`；
  ShortPoll 需 PHP 常驻 daemon，非 PHP 端点缓冲时仍拒绝；HTTP/2 双向流与
  `HalfDuplexChunked` 未实现。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 其它运行时隧道端点，2026-12-30）

- **运行时隧道端点模板块**（新增 `src-tauri/src/tunnel/endpoints.rs`）：
  - `TunnelRuntime`（PHP / JSP / ASPX / Python / Node）按协议 id 或 endpoint 后缀识别，
    扩展名映射 `.php/.jsp/.aspx/.py/.js`；经典 ASP（`builtin.asp.v1`）明确拒绝；
  - JSP / ASPX / Python / Node 四个端点模板共享 PHP 端点的 HTTP DualChannel 协议
    （`ping` / `resolve` / `probe_stream` / `push` / `pull` / `stop` / `destroy` / `start`），
    令牌仅嵌 SHA-256 哈希并常量时间校验；`start` 返回 `ok=false`（非持久旧版每 pull
    窗口 TCP 中继），支持 OPEN/DATA/WINDOW_UPDATE/HALF_CLOSE/RESET/HEARTBEAT 与双向窗口更新；
  - Python 为 CGI 脚本；Node 同时支持 CGI 与 `node endpoint.js [port]` 独立 HTTP 服务；
    JSP 使用 `SocketChannel`、ASPX 使用 `Socket` 非阻塞中继；JSP/ASPX 模板当前仅做载荷
    构造/结构校验，未在 Servlet/IIS 容器端到端执行。
- **部署集成**（`webshell.rs` / `commands.rs` / `tunnel/mod.rs`）：
  - 新增 `deploy_tunnel_carrier`（按会话协议/端点后缀选择运行时）与
    `deploy_runtime_carrier`；`DeployedCarrier` 记录 `runtime`；
    `deploy_php_carrier` 保留兼容；`open_tunnel_with_carrier_sync` 改用
    `deploy_tunnel_carrier`；
  - Python/Node 部署后尽力执行 `chmod 755`（CGI 可执行位，失败忽略）；非 PHP 端点
    跳过 PHP daemon `?op=start`，保持 `persistent=false`（SOCKS5 UDP/BIND 回 `rep=0x07`）。
- **测试**：
  - 新增 `endpoints::tests::runtime_detection_and_extensions` 与
    `payloads_embed_hash_and_not_placeholder`（四运行时哈希嵌入/标记/结构）；
  - 新增 `webshell::tests::deploy_python_endpoint_round_trip_through_cgi`（真实 CGI
    测试服务：ping/probe/parse resolve/小载荷 + 300 KiB 大载荷 WINDOW_UPDATE 往返，
    非持久模式，端点不含明文令牌）；
  - 新增 `webshell::tests::deploy_node_endpoint_round_trip_through_cgi`（真实 CGI
    测试服务：resolve + `transact` 往返，非持久模式，端点不含明文令牌）；
  - 测试夹具 `CgiServer`（Python 线程化 CGI 测试服务器，转发全部 `HTTP_*` 头并流式
    回写）与 `FileOnlyProtocol` 对 `.py/.js` 写入后设置 0755；
  - 后端 `dosword` 单测 327 项通过，前端 76 项通过（未改动）。
- **边界**：非 PHP 端点无持久 daemon（UDP ASSOCIATE / BIND 不可用，pull 窗口结束仍重置
  连接）；Python/Node 依赖 CGI/脚本可执行配置；JSP/ASPX 未做真实容器端到端验证。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 锁定状态前端面板与到期提醒，2026-12-30）

- **SOCKS5 锁定状态面板**（`src/components/SocksLocksPanel.tsx` + `SettingsView`）：
  - 在「系统设置 → 安全门禁」内嵌 `SocksLocksPanel`，每 5s 轮询
    `tunnel_socks_list`，以每 1s tick 的本地 deadline 展示每个入口的 IP / 用户名 /
    全局锁定及剩余倒计时；剩余 ≤10s 标记「即将到期」，归零标记「已到期」；
  - 到期提醒：剩余 ≤10s 经 Toast 推送一次「锁定即将到期」，归零推送一次「锁定已到期」；
    提醒状态按锁定键跟踪，锁定消失/刷新后清理，重新锁定到更长期限时重新武装；
  - 逐项解锁（IP → `sourceIp`、用户名 → `username`、全局 → 空对象清空全部）与单入口
    「全部解锁」，操作中禁用按钮，失败 Toast + 错误提示；支持刷新、加载/空态/错误横幅；
  - 导出 `toTimedServers` / `remainingSecs` / `lockScopeLabel` 纯函数与可注入的
    `SocksLockClient`，便于单测。
- **测试**：
  - 新增 `src/components/SocksLocksPanel.test.tsx`（4 项）：逐项/全部解锁调用参数；
    无入口与无锁定空态；假时钟下「即将到期」与「已到期」Toast 提醒；加载失败错误；
  - 前端 `pnpm test` 76 项通过（新增 4 项），`pnpm check` / `pnpm lint` /
    `pnpm check:ipc` 通过；后端未改动（323 项保持通过）。
- **边界**：面板内提醒仅在挂载期间生效（无后台常驻提醒）；轮询间隔默认 5s，倒计时
  以本地 deadline 计算并随轮询校正；全局锁通过空对象 `unlock`（清空全部锁定）解除。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 本地 SOCKS5 渐进退避与全局阈值，2026-12-30）

- **渐进退避**（`tunnel/socks5.rs` `AuthLimiter` + `server_socks5_handshake`）：
  - 新增 `authBackoffBaseMs`（默认 100ms，0 关闭）与 `authBackoffMaxMs`
    （默认 5000ms，开启时不得小于基数，否则启动拒绝）；
  - 下一次认证延迟 = `min(max, base * 2^(窗口内已有失败次数-1))`，IP 与用户名维度取
    较大值；在锁定检查通过后、校验凭据前 `sleep` 施加，睡眠后再次复查锁定；认证
    成功清零计数。
- **全局阈值**：
  - 新增 `authGlobalMaxFailures`（默认 30，0 关闭）：`authWindowSecs` 内跨 IP/用户名
    累计所有认证失败，达到阈值即全局锁定 `authLockoutSecs` 并清空全局失败计数；
  - 全局锁期间新连接握手前直接断开、握手阶段回 `[1,1]`，不重复刷审计；
  - `SocksAuditScope` 新增 `Global`：全局锁定写入 `AuthLockout(scope=global)` 审计并
    推送 `dosword://audit-alert`；锁清单返回 `{scope:"global", target:"*"}`；
  - `AuthUnlockCounts` 新增 `global`，`tunnel_socks_unlock` 全部解锁时清除全局锁并
    返回 `unlockedGlobal`；定向解锁 IP/用户名不清除全局锁；
  - `tunnel_socks_start` 与 `src/api.ts` 透传 `authBackoffBaseMs` / `authBackoffMaxMs` /
    `authGlobalMaxFailures`。
- **测试**：
  - 新增 `auth_limiter_progressive_backoff_and_global_threshold`（退避递增/封顶/成功
    清零；跨源累计全局阈值、锁清单 global、定向解锁保留全局锁、全部解锁清除）；
  - 新增 `socks5_progressive_backoff_and_global_threshold_lockout`（真实 PHP daemon：
    第 2/3 次失败耗时递增并封顶，第 3 次触发全局锁与审计，锁定期间正确凭据被拒且
    无新审计，过期恢复，全部解锁）；
  - 新增 `socks5_auth_backoff_validation_rejects_inverted_limits`；
  - 后端 `dosword` 单测 323 项通过，前端 72 项通过。
- **边界**：渐进退避通过握手中线程睡眠实现，最大阻塞受 `authBackoffMaxMs` 限制；
  全局锁与 IP/用户名锁共享 `authLockoutSecs` 与 `authWindowSecs`；无认证模式仍可被
  全局锁拦截。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 目标侧解析结果缓存与解析策略，2026-12-30）

- **目标侧 DNS 解析缓存**（`tunnel/socks5.rs` `DnsResolver`）：
  - 按归一化 host（trim / 小写 / 去尾点）缓存 PHP `?op=resolve` 结果，共享于
    CONNECT / UDP ASSOCIATE / BIND 期望对端校验；
  - 新增 `dnsCacheTtlSecs`（默认 60，0 关闭正向缓存）与
    `dnsNegativeCacheTtlSecs`（默认 10，0 关闭失败/空结果负缓存）；
  - 缓存上限 256 条，满时先清理过期项再淘汰最早到期项；缓存不绕过目标守卫，
    每次使用仍对全部解析 IP 执行 `TargetGuard` 复检。
- **多 IP 解析策略**：
  - 新增 `dnsPrefer`：`any`（默认，解析顺序）/ `ipv4` / `ipv6`（优先族存在时
    仅在该族内选，否则回退全部）；非法值启动时拒绝；
  - 新增 `dnsRoundRobin`（默认 false）：为 true 时在候选族内按原子序号轮询固定 IP，
    缓存命中时同样轮换；
  - `Socks5Options`、`tunnel_socks_start` 与 `src/api.ts` 同步透传
    `dnsCacheTtlSecs` / `dnsNegativeCacheTtlSecs` / `dnsPrefer` / `dnsRoundRobin`。
- **测试**：
  - 新增 `dns_resolver_caches_results_and_applies_resolution_policy`（本地假 resolve
    端点计数：host 归一化正缓存命中、轮询切换 IP、空结果负缓存、TTL 过期重解析、
    `dnsPrefer=ipv6` 选 `::1` 且任一解析 IP 未过 CIDR 复检仍拒绝）；
  - 新增 `socks5_dns_prefer_validation_rejects_unknown_policy`；
  - 扩展 `forbidden_targets_and_cidr_guard_are_enforced` 覆盖优选族/回退/轮询/非法值；
  - 后端 `dosword` 单测 320 项通过，前端 72 项通过。
- **边界**：缓存条目按 SOCKS5 服务实例隔离，随隧道监听器销毁；缓存只保存目标侧
  解析结果，策略复检每次执行；多线程并发未命中可能重复解析一次。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 UDP 关联空闲超时与多目标流回收，2026-12-30）

- **UDP ASSOCIATE 空闲超时**（`tunnel/socks5.rs`）：
  - 关联维护最近有效 UDP 收发时间，超过 `udpIdleTimeoutSecs`（默认 120s，0 关闭）无
    收发即结束关联：关闭 TCP 控制连接并回收全部目标伪流；
  - 新增 `Socks5Options.udp_idle_timeout_secs`、`tunnel_socks_start` 参数
    `udpIdleTimeoutSecs` 与 `src/api.ts` 透传。
- **UDP 多目标流回收**（`tunnel/socks5.rs`）：
  - 每个目标伪流记录最近收发活动时间，超过 `udpTargetIdleTimeoutSecs`（默认 60s，
    0 关闭）未活动即关闭并发送 RESET 清理；
  - 新增单关联目标伪流上限 `udpMaxTargets`（默认 32，范围 1–64），达到上限时按最久
    未活动（LRU）回收一个目标流再建立新目标流；非法值启动时返回
    `udpMaxTargets 必须在 1-64 之间`；
  - 新增 `Socks5Options.udp_target_idle_timeout_secs` / `udp_max_targets`，
    `tunnel_socks_start.udpTargetIdleTimeoutSecs` / `udpMaxTargets` 与前端透传。
- **测试**：
  - 新增 `socks5_udp_association_idle_timeout_closes_control_and_reclaims_streams`
    （真实 PHP daemon，关联空闲 1s：回显后静默 1.3s 控制连接 EOF、UDP 中继停止转发）；
  - 新增 `socks5_udp_multi_target_streams_are_reclaimed_by_lru_and_idle`（真实 PHP
    daemon，`udpMaxTargets=2`、目标空闲 1s、关联超时关闭：多目标切换按 LRU 回收并
    可重新建流，静默后目标可重建且关联保持存活）；
  - 新增 `socks5_udp_max_targets_validation_rejects_out_of_range`（0/65 拒绝）；
  - 后端 `dosword` 单测 318 项通过，前端 72 项通过。
- **边界**：目标伪流回收向 daemon 发 RESET 后立即移除本地状态；`udpIdleTimeoutSecs=0`
  与 `udpTargetIdleTimeoutSecs=0` 分别关闭对应超时；UDP 仍为无连接语义，回收后重新
  发往同一目标会新建伪流，不保留应用层会话。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 BIND 队列满背压与候选超时清理，2026-12-30）

- **BIND 队列满背压**（`tunnel/webshell.rs`）：
  - 候选队列达到 `max_pending` 时不再 accept 后关闭新连接；daemon 将监听 socket 移出
    `stream_select` 读集合，新连接留在内核 accept backlog 等待槽位释放，形成 TCP 背压；
  - 候选被 REJECT / 超时清理释放槽位后，监听 socket 自动回到读集合恢复 accept。
- **BIND 候选超时清理**（`tunnel/webshell.rs` + `tunnel/socks5.rs`）：
  - 每个入队候选记录入队时间，超过候选超时（默认 30s，0 关闭）后 daemon 关闭其
    socket 并从队列移除；若为当前已呈现候选则清除呈现状态并自动呈现下一候选；
  - 新增 `Socks5Options.bind_candidate_timeout_secs`、`tunnel_socks_start` 参数
    `bindCandidateTimeoutSecs` 与 `src/api.ts` 透传；
  - BIND OPEN 目标扩展为 `bind:<host>:<port>|<maxPendingPeers>|<candidateTimeoutMs>`
    （兼容旧 `bind:<host>:<port>:<maxPendingPeers>` 解析，PHP 侧默认 30000ms）；
  - 请求级策略扩展 `BindPolicyOverride` 新增 `candidateTimeoutSecs`：按
    `min(服务器超时, 请求值)` 只收紧不放宽，0 不能关闭服务器已设置超时；服务器未设置
    时请求可开启；
  - `ACCEPT(1)` 指向已超时清理的候选时 daemon 以 RESET 结束该 BIND 伪流。
- **测试**：
  - 新增 `socks5_bind_queue_full_backpressures_until_candidate_rejected`（真实 PHP
    daemon + 原始 Mux 客户端，maxPending=1：peer2 在队列满时保持连接打开，REJECT
    cid1 后 daemon 恢复 accept 呈现 peer2，ACCEPT 后双向桥接）；
  - 新增 `socks5_bind_candidate_timeout_prunes_stale_peers_and_advances_queue`（真实
    PHP daemon，1200ms 候选超时：已呈现/排队候选到期关闭，剩余候选自动提升，后续
    新候选获得递增 id 并正常桥接）；
  - 扩展 `bind_request_policy_override_only_tightens_server_policy` 与
    `bind_peer_record_and_decision_encoding` 覆盖 `candidateTimeoutSecs` 与目标编码；
  - 后端 `dosword` 单测 315 项通过，前端 72 项通过。
- **边界**：背压依赖内核监听 backlog，队列长期满时新连接在 backlog 等待而非收到
  显式失败；候选超时仅清理目标侧队列，客户端等待对端仍受 `bindIdleTimeoutSecs` 约束。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 BIND 多入站并发队列，2026-12-30）

- **BIND 并发候选队列**（`tunnel/webshell.rs` + `tunnel/socks5.rs`）：
  - PHP daemon 监听侧改为批量 `stream_socket_accept`，并发入站连接进入有界 FIFO
    候选队列（上限经 OPEN 目标 `bind:<host>:<port>:<maxPendingPeers>` 传入，默认 8，
    范围 1–64）；队列满时立即关闭新连接，监听不再因等待客户端决定而暂停；
  - daemon 一次只向客户端呈现队首候选：`Peer` 控制记录载荷扩展为
    `"<cid> <ip:port>"`；客户端按序列校验，策略拒绝时发送带 4 字节大端候选 id 的
    `REJECT(2)` 控制记录（`tag+len(4)+cid(4)`）关闭该候选并呈现下一个；接受时发送
    `ACCEPT(1)+cid`，daemon 关闭监听与其余排队候选，仅将选中的 socket 转为桥接；
  - 新增 `Socks5Options.bind_max_pending_peers`（默认 8）与
    `tunnel_socks_start.bindMaxPendingPeers` / `src/api.ts` 的
    `bindMaxPendingPeers` 透传；非法值（0 或 >64）启动时拒绝；
  - 请求级策略扩展 `BindPolicyOverride` 新增 `maxPendingPeers`：按
    `min(服务器上限, 请求值)` 只收紧不放宽，0 或 >64 首应答回 `rep=0x01`。
- **测试**：
  - 更新 `socks5_bind_peer_policy_rejects_disallowed_peer` 为 `bindMaxPendingPeers=2`
    下两个对端并发入队、按候选 id 逐个拒绝并关闭的场景；
  - `bind_request_policy_override_only_tightens_server_policy` 覆盖
    `maxPendingPeers` 收紧/不放宽/非法值拒绝；
  - 新增 `bind_peer_record_and_decision_encoding` 覆盖 Peer 载荷与带候选 id 的
    ACCEPT/REJECT 编码；
  - 后端 `dosword` 单测 313 项通过，前端 72 项通过。
- **边界**：同一 BIND 关联最终只桥接一个合格对端；队列满时新连接直关不回到监听；
  daemon 关闭其余候选后不会发送额外通知。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。

### 新增（P5 BIND 按请求粒度策略覆盖，2026-12-30）

- **BIND 请求级策略扩展**（`tunnel/socks5.rs`）：
  - `CMD=0x02` 支持私有地址类型 `ATYP=0xF0`：`len(4, 大端) + JSON(1–4096B)`，字段
    `expectHost`/`expectPort`/`bindHost`/`allowedCidrs`/`deniedCidrs`/`portMin`/
    `portMax`/`idleTimeoutSecs`（`deny_unknown_fields`，非 BIND 命令使用回 `0x08`）；
  - 新增 `BindPolicyOverride` / `EffectiveBindPolicy` / `merge_bind_policy`：
    **只收紧不放宽**服务器策略——CIDR 白名单取交集（交集为空表示拒绝所有对端；空数组
    不追加限制且不能清除服务器白名单）、黑名单取并集、端口范围取交集、空闲超时取
    更短正值（请求 0 不能关闭服务器超时）；`bindHost` 必须为 IP 字面量，服务器回环
    监听时请求不能改为非回环地址；
  - 非法 CIDR/端口/逆序范围/未知 JSON 字段等假配置在首应答回 `rep=0x01`；
  - `SocksRequest` 携带 `bind_override`，`handle_bind` 用合并后的有效策略进行
    `bind:` 目标监听、对端校验与等待/桥接空闲超时。
- **测试**：
  - `bind_request_policy_override_only_tightens_server_policy`：白名单交集为空/空数组
    继承/请求白名单生效、黑名单并集、端口范围交集、空闲超时取短且 0 不能关闭、
    bindHost 回环保护、非法 CIDR/端口逆序/未知字段拒绝；
  - `socks5_bind_request_policy_extension_is_enforced`：真实 PHP daemon，`ATYP=0xF0`
    请求白名单 127/8 接受并双向桥接；请求白名单 10/8 + idle=1s 拒绝 127 对端并在
    超时后回 `rep=0x04`；请求 `bindHost=0.0.0.0` 首应答 `rep=0x01`；
  - 后端 `dosword` 单测 312 项通过，前端 72 项通过。
- **边界**：策略覆盖仅支持 BIND；语义为只收紧，不能扩权或清除服务器限制；JSON
  扩展为非标准地址类型，需客户端显式发送 `ATYP=0xF0`。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 BIND 多入站连接与空闲超时，2026-12-30）

- **BIND 多入站候选**（`tunnel/socks5.rs` + PHP daemon）：
  - PHP daemon 监听收到入站连接后不再立即关闭监听，而是暂存候选 socket 并向客户端
    发送 `Peer` 控制记录、等待控制决定（`ACCEPT=[1,0,0,0,0]` / `REJECT=[2,0,0,0,0]`）；
  - 客户端策略拒绝（`TargetGuard` / `bindAllowedCidrs` / `bindDeniedCidrs` /
    `bindPortMin` / `bindPortMax`）时发送 `REJECT`，daemon 关闭该候选并继续监听后续
    入站连接；合格候选发送 `ACCEPT` 后 daemon 关闭监听、切换为数据桥接并回第二应答；
  - 期望对端不匹配/域名解析失败仍立即以失败第二应答结束；RESET/清理同时关闭监听、
    挂起候选与当前 socket，避免泄漏。
- **BIND 空闲超时**：
  - `Socks5Options` / `tunnel_socks_start` 新增 `bind_idle_timeout_secs`（默认 120，
    0 关闭）；`src/api.ts` 同步 `bindIdleTimeoutSecs`；
  - 等待对端阶段超过空闲时间回第二应答 `rep=0x04` 并清理（每次候选被拒绝后重新计时）；
  - 桥接阶段（`bridge_stream`）无上下行流量超过空闲时间自动关闭 SOCKS 连接并 RESET
    目标流；CONNECT 流不启用该空闲超时。
- **测试更新**：
  - `socks5_bind_peer_policy_rejects_disallowed_peer`：连续两个不在白名单的入站候选均被
    关闭且监听保持，静默超过 1s 后第二应答 `rep=0x04`；
  - `socks5_bind_accepts_inbound_peer_through_real_php_carrier`：开启
    `bindIdleTimeoutSecs=2`，完成往返后无流量 2.3s 验证连接被空闲超时关闭；期望对端
    不匹配仍回 `rep=0x02`；后端 `dosword` 单测 310 项通过，前端 72 项通过。
- **边界**：一个 BIND 关联最终仍只桥接一个合格对端（多候选为顺序评估，不支持多对端
  并发复用）；策略/空闲参数为服务器级固定配置。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 BIND 期望对端 CIDR/端口范围策略，2026-12-30）

- **BIND 入站对端策略**（`tunnel/socks5.rs` `BindPeerPolicy`）：
  - `Socks5Options` / `tunnel_socks_start` 新增 `bind_allowed_cidrs` /
    `bind_denied_cidrs`（对端 IP 白/黑名单）与 `bind_port_min` / `bind_port_max`
    （对端源端口闭区间，可只给一端，另一端默认 1 / 65535）；`src/api.ts` 同步
    `bindAllowedCidrs` / `bindDeniedCidrs` / `bindPortMin` / `bindPortMax`；
  - `validate_bind_peer` 在校验 `TargetGuard` 后、期望对端匹配前执行策略，不满足回
    `rep=0x02`；非法 CIDR、端口为 0 或 `bindPortMin > bindPortMax` 在启动时拒绝；
  - 启动时解析并缓存策略，无运行期分配开销。
- **测试**：
  - `bind_peer_policy_enforces_cidr_and_port_ranges`：CIDR 白名单外/黑名单、端口低于
    下限/高于上限、仅下限/仅上限边界、非法配置拒绝；
  - `socks5_bind_peer_policy_rejects_disallowed_peer`：真实 PHP daemon，白名单仅
    `10.0.0.0/8`、实际对端 `127.0.0.1`，第二应答 `rep=0x02`；
  - 既有 BIND 集成测试开启 `bindAllowedCidrs=127.0.0.0/8` 与端口范围 `1-65535` 验证
    策略内对端正常桥接；后端 `dosword` 单测 310 项通过，前端 72 项通过。
- **边界**：策略为服务器级（启动时固定），不支持按 BIND 请求粒度覆盖；仍只接受
  单个入站连接；见 `docs/15` 第 3 节。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 按用户名维度限速与手工解锁，2026-12-30）

- **用户名维度限速**（`tunnel/socks5.rs`）：
  - `AuthLimiter` 改为按源 IP 与用户名两个维度分别维护滑动窗口失败计数并独立锁定；
  - `Socks5Options` / `tunnel_socks_start` 新增 `auth_username_max_failures`（默认 5，
    0 关闭）；用户名状态表上限 2048 条并及时清理过期项；
  - 用户名锁定时在 RFC 1929 认证阶段直接回 `[1,1]`（不进入密码校验），锁定期内
    不新增审计；认证成功后同时清除该 IP 与用户名的失败计数；
  - `SocksAuditAlert` 新增 `scope`（`ip`/`username`）与 `username` 字段；审计
    `tunnel.socks.auth_failed` / `tunnel.socks.auth_lockout`、Tauri 事件
    `dosword://audit-alert` 与前端 Toast 均带上作用域/用户名（仍不含密码原文）。
- **手工解锁**：
  - `Socks5TunnelServer::{auth_locks, unlock_auth}`；`tunnel_socks_list` 返回当前锁定
    清单（scope/target/remainingSecs，向上取整到秒）；新增 `tunnel_socks_unlock`
    命令按 `sourceIp`/`username` 解锁（留空则清空该维度或全部）并写
    `tunnel.socks.unlock` 审计；
  - `src/api.ts` 新增 `TunnelSocksAuthLock` / `TunnelSocksUnlockResult` 与
    `tunnelSocksUnlock` 封装，`TunnelSocksStartOptions` 补
    `authUsernameMaxFailures`。
- **测试**：新增 `auth_limiter_separates_ip_and_username_and_unlocks`（IP/用户名独立
  计数与锁定、摘要、按维度/全部解锁、成功重置）与
  `socks5_username_rate_limit_and_manual_unlock`（真实 PHP daemon：用户名词值锁定、
  锁定期拒绝、手工解锁后恢复转发）；后端 `dosword` 单测 308 项通过，前端 72 项通过。
- **边界**：无渐进退避/全局阈值、无锁定到期前自动提醒；用户名状态表上限 2048；
  见 `docs/15` 第 3 节。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 认证失败限速与审计告警，2026-12-30）

- **认证失败限速**（`tunnel/socks5.rs` `AuthLimiter`）：
  - `Socks5Options` / `tunnel_socks_start` 新增 `auth_max_failures`（默认 5，0 关闭）、
    `auth_window_secs`（默认 60）、`auth_lockout_secs`（默认 60）；`src/api.ts` 同步
    `authMaxFailures` / `authWindowSecs` / `authLockoutSecs`；
  - 按源 IP 维护滑动窗口失败计数；达到阈值后临时锁定该源 IP，锁定期间直接断开
    （不再进入认证流程且不重复写审计），锁定期满自动恢复；认证成功后清零失败计数。
- **审计告警**：
  - SOCKS5 握手区分认证失败与协议错误；失败产生结构化 `SocksAuditAlert`
    （`AuthFailed` / `AuthLockout`），命令层 `SocksAuditSink` 写入 `audit_events`：
    `tunnel.socks.auth_failed`（outcome `failed`）与 `tunnel.socks.auth_lockout`
    （outcome `alert`），detail 含 socks/tunnel/source/attempts/lockout，**不含密码原文**；
  - 同时发送 Tauri 事件 `dosword://audit-alert`；`src/App.tsx` 监听并以全局 Toast
    「安全审计告警」展示。
- **测试**：新增 `tunnel::socks5::tests::socks5_auth_failures_are_rate_limited_and_audited`
  （真实 PHP daemon；3 次错误触发限速/锁定告警、锁定期拒绝正确凭据且无审计刷屏、
  锁定期满恢复、成功后失败计数清零）；后端 `dosword` 单测 306 项通过，前端 72 项通过。
- **边界**：限速按源 IP 维度（本地 SOCKS 通常同源 127.0.0.1，可能影响同机其他客户端），
  无按用户名维度/渐进退避/手工解锁；见 `docs/15` 第 3 节。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 SOCKS5 BIND，2026-12-30）

- **SOCKS5 BIND（RFC 1928 CMD=0x02）**（`src-tauri/src/tunnel/socks5.rs`）：
  - `Socks5Options` / `tunnel_socks_start` 新增 `bind_host`（默认 `127.0.0.1`；可配
    `0.0.0.0` 或目标网卡 IP），`src/api.ts` 同步 `bindHost`；
  - `handle_bind`：通过 `bind:<bindHost>:0` 伪流让目标侧 PHP daemon 创建 TCP 监听；
    首应答返回绑定地址；对端连入后 daemon 发送 `Peer` 控制记录，客户端校验期望对端
    （IP 字面量精确匹配 / 域名经目标侧 `resolve_host` 匹配 / 期望端口非 0 时匹配，
    并对实际对端 IP 过 `TargetGuard`），通过后发第二应答；
  - `Bound`/`Peer` 控制记录格式 `tag(1) + len(4, 大端) + payload`，之后为对端原始
    数据；桥接复用逻辑流 DATA 窗口背压与半关闭语义；
  - 每次 BIND 只接受一个入站连接；常驻 daemon 不可用回 `rep=0x07`；期望对端不匹配
    第二应答回 `rep=0x02`。
- **PHP daemon BIND 伪流**（`webshell.rs` 模板）：
  - `bind:host:port` 创建非阻塞监听 socket，计算可回连的绑定地址（通配绑定替换为
    探测到的本机 IP，兜底 `127.0.0.1`）；发送 `Bound` 记录并回 `OPEN_OK`；
  - `stream_select` 监听可读时 `stream_socket_accept` 接收对端，关闭监听、转接 peer
    socket 并发送 `Peer` 记录；peer 数据经统一 `emit` 缓冲按窗口切分 DATA 帧输出，
    client 数据写回 peer 并支持半关闭。
- **测试**：新增 `tunnel::socks5::tests::socks5_bind_accepts_inbound_peer_through_real_php_carrier`
  （真实 PHP daemon + 目标侧监听；首/第二应答地址校验；双向数据桥接；期望对端不匹配
  返回 `rep=0x02`）；后端 `dosword` 单测 305 项通过，前端 72 项通过。
- **边界**：BIND 依赖常驻 daemon；单次只接受一个对端；期望对端校验支持 IP 精确匹配 /
  域名解析匹配 / 端口精确匹配与 `TargetGuard`，未提供 CIDR/端口范围策略；见 `docs/15`
  第 3 节。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 域名解析后 IP 策略复检，2026-12-30）

- **目标侧 DNS 解析端点**（`webshell.rs` PHP 模板）：新增 `?op=resolve&host=...`
  （鉴权后）用 `gethostbynamel` + `dns_get_record(..., DNS_AAAA)` 在目标主机解析域名，
  返回去重后的 IP 列表；`PhpCarrierClient::resolve_host` 封装调用并解析为 `IpAddr`。
- **SOCKS5 解析后策略复检**（`socks5.rs`）：
  - `resolve_pinned_target`：IP 字面量直接过 `TargetGuard`；域名先查元数据/链路本地
    主机名黑名单，再调用目标侧 `resolve_host`；
  - `check_resolved_ips`：对**全部**解析 IP 逐个调用 `TargetGuard.check`
    （元数据/链路本地/未指定 IP + CIDR 白/黑名单），任一不通过即整体拒绝（防多 A
    记录混入绕过）；通过后固定首个 IP 作为连接地址；
  - TCP `CONNECT` 与 UDP `UDP ASSOCIATE` 的每个目标首次建流均走该流程：实际 OPEN
    目标（`udp:` 伪流或 TCP）使用固定 IP 字面量，消除 DNS rebinding / 二次解析差异；
    UDP 响应头仍保留客户端请求的原始域名地址；TCP 策略拒绝回 `0x02`、解析失败回
    `0x04`，UDP 解析/策略失败直接丢弃；
  - 配置 CIDR 白/黑名单时不再一律拒绝域名，而是按解析后 IP 逐项匹配。
- **测试**：`socks5_auth_and_udp_associate_through_real_php_carrier` 增加域名
  `localhost` 的 CONNECT 与 UDP 往返（响应头为 ATYP=3 域名）；`check_resolved_ips`
  单测覆盖混合白名单外/黑名单/元数据/空解析结果；后端 `dosword` 单测 304 项通过。
- **边界**：解析发生在 PHP 端点所在主机，解析失败按 fail-closed 处理；UDP 每个目标
  首次建流时解析、暂未缓存；未做解析结果轮询/IPv6 优先级策略（见 `docs/15` 第 3 节）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 SOCKS5 UDP 与认证，2026-12-30）

- **SOCKS5 用户名密码认证（RFC 1929）**：
  - `Socks5Options` 新增可选 `username` / `password`（必须同时提供或同时省略，1–255 字节），
    经 `tunnel_socks_start(username, password)` 配置；
  - 自行实现 SOCKS5 服务端握手：配置认证时仅协商方法 `0x02`，按
    `VER=1 / ULEN / UNAME / PLEN / PASSWD` 验证（常量时间比较，失败回 `[1,1]`）；
    未配置时仅接受 `0x00` 免认证；凭据不写入策略账本、审计参数或日志。
- **SOCKS5 UDP ASSOCIATE**（`src-tauri/src/tunnel/socks5.rs`）：
  - 支持 `CMD=0x03`：绑定 `127.0.0.1:<随机 UDP 端口>` 并回 `BND.ADDR/PORT`；
  - 仅接受首个客户端 UDP 源地址；解析 SOCKS5 UDP 请求头（`RSV=0`，`FRAG!=0` 丢弃），
    目标经 `TargetGuard` 拦截（云元数据/链路本地/CIDR 白黑名单）；
  - 每个目标映射为隧道逻辑流 `udp:host:port`；DATA 载荷用
    `4 字节大端长度 + 数据报` 保持边界；本地侧暂存/背压受窗口约束；
  - 响应按目标地址重新封装 SOCKS5 UDP 头返回客户端；TCP 控制连接关闭时对全部
    UDP 伪流发 RESET 并清理；常驻端点不可用时回 `rep=0x07`。
- **PHP daemon UDP 伪流**（`webshell.rs` 模板）：daemon 对 `udp:` 目标使用
  `stream_socket_client('udp://...')`，解析长度前缀数据报逐个 `fwrite` 发送；
  `fread(...,65536)` 读取回包并按长度前缀切分 DATA 帧输出，遵守发送窗口。
- **API / 命令**：`tunnel_socks_start` 增加 `username` / `password` 扁平参数；
  `src/api.ts` 的 `TunnelSocksStartOptions` 同步补充。
- **测试**：`tunnel::socks5::tests::socks5_auth_and_udp_associate_through_real_php_carrier`
  （真实 PHP daemon + TCP/UDP 回显目标；未认证/错误密码失败；认证后 CONNECT 往返；
  UDP ASSOCIATE 两次不同长度数据报往返；元数据 UDP 目标被丢弃）；后端 `dosword`
  单测 304 项通过，前端 72 项通过。
- **边界**：UDP ASSOCIATE 依赖常驻 PHP daemon；不支持 BIND 与 UDP 分片；认证无失败
  限速/锁定；域名解析后 IP 的策略复检仍待补（见 `docs/15` 第 3 节）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 常驻 PHP 端点与长连接保持，2026-12-30）

- **常驻 PHP CLI 端点（daemon）**（`src-tauri/src/tunnel/webshell.rs` PHP 模板）：
  - 网络端点新增 `?op=start`：以 `nohup <php-cli> <endpoint.php> daemon <state_base> &`
    拉起独立 CLI 进程；daemon 监听 `127.0.0.1:<随机端口>`，随机令牌与端口写入权限
    `0600` 的 `.daemon` 状态文件，`PING` 探活；
  - daemon 独占目标 `stream_socket_client` socket、持续 drain 上行队列 `.q`，在多个
    HTTP `pull` 请求之间保持 Mux 流状态；`PULL <token> <cursor>` 校验游标后从绝对
    字节偏移继续推送 outbox，并剪除已确认前缀；
  - outbox 受每流发送窗口背压约束（未确认数据有界）；`.daemon.stop` / `destroy`
    停止 daemon 并清理状态；无 puller / 无流空闲 300s 自退。
- **客户端游标续传**（`PhpCarrierClient`）：
  - 新增 `ensure_persistent()` / `is_persistent()`；`deploy_php_carrier` 自动尝试拉起
    常驻端点并在 `DeployedCarrier.persistent` 暴露；
  - `pull_stream` 每次携带 `cursor`（最后已处理完整帧末尾的绝对字节偏移），仅在回调
    成功处理一帧后按 `FRAME_HEADER_LEN + payload_len` 推进；网络 EOF/中断按窗口结束
    返回 `Ok` 以便用同一游标重连续读，协议畸形（`InvalidData`）才报错；
  - 无法启动 daemon（如 `exec` 被禁用 / 无 PHP CLI）时自动回落旧版每请求 pull 路径。
- **SOCKS5 长连接保持**（`src-tauri/src/tunnel/socks5.rs`）：
  - `Socks5TunnelServer::start` 先确保常驻端点在线；
  - `pull_loop` 在常驻模式下遇到 `pull` 窗口正常结束不清空 `MuxEngine` / 路由表 /
    本地连接，直接以同一游标重连下一轮 `pull`，本地 SOCKS5 连接跨窗口存活；旧版回落
    路径仍按窗口重置。
- **测试**：`local_socks5_relays_two_streams_through_real_php_carrier` 改为 600ms
  短窗口并在两次往返间休眠 1400ms（跨多轮 `pull` 重连），同一 SOCKS5 连接仍可用；
  `deploy_and_dual_channel_round_trip_against_real_php` 断言常驻端点已启用，连续
  `transact` 覆盖游标推进/裁切与 `.stop` 重启；后端 `dosword` 单测 303 项通过。
- **边界**：daemon 依赖 POSIX `exec`/`nohup` 与 PHP CLI；同一隧道同一时刻仅允许一个
  载体消费方（SOCKS5 pump 或单次 `transact`）；daemon 空闲 300s 自退（pump 运行期间
  持续拉流不会触发）；`docs/15` 第 3 节记录剩余缺口。


### 新增（P5 本地 SOCKS5 入口，2026-12-30）

- **本地 SOCKS5 入口**（`src-tauri/src/tunnel/socks5.rs`）：
  - 每条隧道最多一个本地回环 SOCKS5 监听（默认 `127.0.0.1:1080`，仅允许回环绑定；运行期间拒绝同隧道的 `tunnel_forward_once`，避免同一载体队列被并发 `pull` 争抢）；
  - 单个共享 `MuxEngine` + 持续 `pull` 循环承载多路本地逻辑流；本地 `CONNECT host:port`
    → `open_stream_to(target)` → 等 PHP 端点 `OPEN_OK` 才回 SOCKS5 成功应答，
    目标拒绝/超时映射为 `0x05` / `0x04`；
  - 双向桥接：隧道→本地按帧投递并透传半关闭；本地→隧道受每流发送窗口约束，
    `Blocked` 时暂存待发缓冲并在 `WINDOW_UPDATE` 后继续；
  - `pull` 窗口结束或载体故障时通知并关闭本地连接，自动重建下一轮 `pull`；
  - 目标确定性拦截 `TargetGuard` / `is_forbidden_target`：云元数据域名与链路本地/
    未指定 IP 一律拒绝，支持可选 `allowedCidrs` / `deniedCidrs`（配置列表时仅允许
    IP 字面量目标）；
  - 命令 `tunnel_socks_start`（先 ping 载体，经策略网关 `tunnel.socks_start` L2 并写账本/审计）
    / `tunnel_socks_stop` / `tunnel_socks_list`；隧道关闭或 TTL 过期自动停止绑定监听；
  - `src/api.ts` 补充 `tunnelOpen/List/Close/ForwardOnce` 与 `tunnelSocksStart/Stop/List`
    TS 类型与封装。
- **测试**：`tunnel::socks5::tests::local_socks5_relays_two_streams_through_real_php_carrier`
  （真实 PHP 内置服务器 + 持续 TCP 回显目标，两条并发本地 SOCKS5 连接各两次往返 +
  元数据目标 `rep=2`），`forbidden_targets_and_cidr_guard_are_enforced`；后端 `dosword`
  单测 303 项通过，前端 72 项通过。
- **边界**：受 PHP 同步 SAPI 的 `pull` 窗口（默认 15s / 上限 30s）限制，窗口结束会断开
  该窗口内 SOCKS5 连接并由 pump 重建下一轮；仅 TCP CONNECT（无 UDP/认证），未做域名
  解析后的 IP 策略复检（见 `docs/15` 第 3 节）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`。


### 新增（P5 真实 WebShell 隧道载体，2026-12-30）

- **PHP 隧道端点**（`src-tauri/src/tunnel/webshell.rs`）：
  - 自包含 PHP 端点写入目标目录 `.dsw_t_<随机>.php`，令牌仅以 SHA-256 哈希嵌入并
    校验 `X-DSW-Tunnel-Token`；端点 URL 从 Shell endpoint 同目录派生；
  - `?op=ping` / `probe_stream` / `push` / `pull` / `stop` / `destroy`；
  - 服务端解析 24 字节帧头，按 `OPEN` 帧载荷中的 `host:port` 建立 TCP 连接
    （`stream_socket_client` + 非阻塞 `stream_select`），完整映射
    `DATA` / `WINDOW_UPDATE` / `HALF_CLOSE` / `RESET` / `HEARTBEAT`，受每流发送窗口约束；
  - `DualChannel` 传输：上行短 POST 原始帧追加队列文件（`flock`），下行流式长连接
    逐帧 flush（`X-Accel-Buffering: no`）；`probe_stream` 以 150ms 间隔分两次 flush
    判断反代是否缓冲，并接入 `select_carrier`（被缓冲时拒绝部署并说明原因）。
- **帧与 Mux 扩展**：`OPEN` 帧允许 `4 字节初始窗口 + host:port`（上限 512B，
  校验 UTF-8/无控制字符）；新增 `MuxEngine::open_stream_to(target)`。
- **客户端载体**（`PhpCarrierClient`）：`probe` / `push_frames` / `pull_stream` /
  `transact`（`OPEN`→`OPEN_OK`→`DATA`+`HALF_CLOSE`→响应直至目标 `HALF_CLOSE`）。
- **命令集成**：
  - `tunnel_open` 新增 `sessionId` / `remoteDir`：打开隧道后在目标部署 PHP 端点、
    探测载体并登记，返回 `carrierReady` / `carrierEndpoint`；失败自动关闭隧道并清理；
  - 新增 `tunnel_forward_once(tunnelId, target, payloadB64, maxMs)`：经 `MuxEngine`
    与真实 PHP 载体完成单流请求-响应，走策略网关 `tunnel.forward`（L2，云元数据拦截），
    关闭隧道时清理远端端点文件。
- **测试**：`tunnel::webshell::tests::deploy_and_dual_channel_round_trip_against_real_php`
  使用真实 PHP 内置服务器（多 worker）与本地 TCP 回显目标，覆盖端点部署、`DualChannel`
  探测、小载荷与 64 KiB 跨帧载荷往返、目标不可达失败；另新增 OPEN 目标地址 / Mux /
  `forward_once` 策略门禁测试。后端 `dosword` 单测 301 项通过。
- **边界**：当前仅 PHP `DualChannel` 载体与单流事务；`pull` 生命周期默认 15s / 上限
  30s，同步 SAPI 下跨请求不保留目标 socket；本地 SOCKS5 入口、`ShortPoll` 降级、
  其它运行时端点与 LB 亲和仍未实现（见 `docs/15` 第 3 节）。
- **文档**：更新 `docs/15-P5-独立隧道与载体降级.md`、`docs/13`、`docs/18`。


### 新增（P4–P8 缺口收尾，2026-12-29）

- **P5 活跃隧道注册表**：`AppState.tunnels` + `tunnel::registry_open/registry_list/
  registry_close` + Tauri 命令 `tunnel_open` / `tunnel_list` / `tunnel_close`；
  TTL 到期在列表/打开时惰性回收并写 `tunnel.close` 账本，测试覆盖登记/关闭/过期回收。
- **P6 `.user.ini` 备份还原**：新增 `php::restore_ini_from_backup` 与
  `commands::restore_php_user_ini_backup`；卸载成功且有活跃会话时按句柄备份完整回写
  （只还原 `.user.ini`，不立即删除载荷以免 TTL 内 500）；载荷自毁失败时走同一还原兜底
  并重新只读核验后才标 `VERIFIED_REMOVED`。
- **P7 图谱收尾**：
  - `kg::reject_hypothesis`（必须带理由，拒绝后不可晋升、不进入模型上下文）；
  - `kg::subgraph_from`（无向 BFS k-hop 子图，深度 1–4、最多 200 节点）；
  - `kg::resolve_placeholders` 接入 P3 原语：`db.query` 连接参数与 `net.http_req`
    的 URL/Header/Body 在策略放行后自动还原 `{{VAULT_CRED_xxxx}}`（真实凭据不落账本）；
  - 新增 Tauri 命令 `kg_reject_hypothesis` / `kg_subgraph` 与 MCP 工具
    `dosword_kg_reject_hypothesis` / `dosword_kg_subgraph`；
  - 前端新增 `KgPanel`（「更多 → 知识图谱」：统计、事实/假设/边、批准不可信节点、
    填写理由拒绝假设）及对应 API 封装。
- **P8 工作台收尾**：
  - 底栏新增「异步任务」触发器和 `JobsDrawer`（轮询任务列表、取消运行中任务）；
  - 命令面板新增动作型命令：刷新 Shell 状态、打开策略账本/异步任务、切换策略档位
    NORMAL / DEGRADED / FROZEN；
  - 审批收件箱新增 300ms 冷静期、按 op 风险徽标与批量聚合、可选理由随审批写入审计
    （后端 `policy_resolve_approval` 增加 `reason: Option<String>`）；
  - 新增 `opInvoke` / `opJobList` 等 API 封装与对应测试。
- **顺带修复**：`NativeFeaturePlugin::execute_json` 将插件返回的
  `{"ok": false, "error": "..."}` 还原为 `Err(error)`，修复示例插件已构建时的单测失败。
- **文档**：更新 `docs/13`、`docs/15`–`docs/18` 的缺口状态。
- 测试：后端 `dosword` 单测 296 项通过，前端 vitest 13 文件 72 项通过；
  `cargo clippy --all-targets -D warnings`、`cargo fmt --check`、`pnpm check/lint/build`
  与 IPC 契约检查通过。


### 新增（P8 双模工作台，2026-12-29）

- **两段式布局**：
  - 新资产首页 `HomeView`（搜索 + 工作区胶囊 + 资产表格，双击/「打开」进入单会话工作区）；
  - `ShellDetailView` 收敛为严格 6 个一级 Tab：概览与画像 / 文件管理 / 数据库与配置 /
    原生执行 / 隧道与驻留 / 更多（操作笔记 + 功能插件子切换）；
  - 保留多 Shell 标签常驻挂载、终端回滚缓冲与隐藏标签暂停轮询。
- **概览与画像**：`ProfileSummary` 展示 P2 防御画像摘要（新鲜度、Tier、欺骗分、
  RASP / exec 锁定 / 只读根 / 未知防御），支持 T0 刷新。
- **OPSEC 胶囊**：顶栏展示策略网关熔断状态与待审批数，降级/冻结变色，点击打开 AI 抽屉。
- **AI 协同抽屉**：默认关闭且不渲染（0px）；Ctrl/Cmd+J 切换；含「助手流」（纯手工
  协同说明）与「待审批」；审批收件箱消费策略网关统一审批队列（批准/拒绝）。
- **账本抽屉**：底栏「策略记录」打开；展示最近账本记录并支持哈希链校验；
  detail 按不可信数据渲染。
- **命令面板**：Ctrl/Cmd+K 打开，按关键字过滤导航命令，支持 Enter/点击执行与 Escape 关闭。
- **不可信数据渲染**：`sanitizeUntrusted` 剥离 ANSI（CSI/OSC/ESC）、C0 控制符、
  零宽/双向字符；`UntrustedText` 以 React 纯文本节点 + `TARGET DATA` 徽标展示，
  绝不使用 `dangerouslySetInnerHTML`。
- **API 类型与封装**：补充 `policy_*` / `ledger_*` / `profile_*` 的 TS 类型与 invoke 封装。
- **文档**：`docs/18-P8-双模工作台.md`。
- 测试：新增 5 个前端测试文件（HomeView、ApprovalInbox、AiDrawer、CommandPalette、
  sessionTabs、untrusted），前端 vitest 63 项通过。
- 说明：隧道拓扑视图、右键快捷菜单、底栏任务/调试抽屉、命令面板动作型命令、
  审批 300ms 冷静期与 Break-Glass、图谱/Copilot 真实内容尚未实现（见 docs/18）。


### 新增（P7 AI 编排与目标知识图谱，2026-12-29）

- **目标知识图谱**（`src-tauri/src/kg/`，迁移 v14：`kg_nodes` / `kg_edges` / `vault_secrets`）：
  - 9 类核心实体：host / service / route / config_source / credential_ref /
    memory_anchor / defense_component / tunnel / artifact_handle；
  - **事实/假设双轨**：事实必须带来源（`source` / `sourceOpId`）并记录
    `observed_at` / `updated_at`；假设固定 `unverified`，不能通过 `upsert_fact`
    覆盖升级，只有显式 `promote_hypothesis`（携带新的验证证据）才变成
    `verified` 事实；TTL 到期自动标 `stale`；
  - **凭据占位符库**：属性/证据中的 password / token / secret / api_key 等字段值
    先写入本地 `vault_secrets`（`SecretStore` 加密，磁盘为 `enc:v1:` 密文），
    图谱只保留 `{{VAULT_CRED_xxxx}}` 占位符；
  - **污点隔离上下文**：`build_model_context` 只输出确定性事实与标注未核验的假设；
    `trust_level = untrusted_target_data` 的原始回显默认扣留（只返回 id 列表），
    显式 `approve_node_for_context` 后才放入带随机定界符的 `untrustedEnvelopes`；
  - 关系边 `upsert_edge`、子图查询 `query_graph`（类型/轨道/实例/状态/文本过滤）与统计；
  - Tauri 命令：`kg_upsert_fact`、`kg_add_hypothesis`、`kg_promote_hypothesis`、
    `kg_query`、`kg_approve_node`、`kg_stats`、`kg_upsert_edge`、`kg_model_context`；
  - MCP 工具：`dosword_kg_query`（只读）、`dosword_kg_context`（只读）、
    `dosword_kg_add_hypothesis`（写入级）、`dosword_kg_promote_hypothesis`（写入级）。
- **多模型配额熔断**（`src-tauri/src/ai/quota.rs`）：按模型维护 60 秒滑动窗口
  RPM / TPM / 每分钟费用 + 累计费用预算；首选超限自动降级备用模型，全部超限
  返回最后拒绝原因；时间点可注入，确定性测试。
- **无外部 LLM 依赖**：本模块不调用任何模型 API，断网 / 清空 API Key 时
  P1–P6、知识图谱与本模块照常工作。
- **文档**：`docs/17-P7-AI编排与目标知识图谱.md`。
- 测试：事实来源/时间戳、假设不自动升级、显式晋升、凭据占位符与磁盘加密、
  不可信回显扣留/批准信封、TTL stale、边与子图、配额窗口/费用/降级路由；
  后端 292 项单测通过。
- 说明：实际 LLM 客户端/内置 Copilot、黑板编排与子图投影片、自动事实抽取器、
  凭据占位符在执行原语前的自动还原、前端图谱视图尚未实现（见 docs/17 第 3 节）。


### 新增（P6 载荷工坊生命周期，2026-12-29）

- **幂等注入**：`memshell_install` 写入前按「同形态 + 同目标坐标」查现有
  `active / pending / stale` 句柄（`php_user_ini` 比对 `.user.ini` 路径、
  `aspx_global` 比对 `Global.asax` 路径、`php_fcgi` 比对 FPM 目标 +
  `SCRIPT_FILENAME`），命中直接复用已有句柄并审计「未重复注入」，重复注入不叠加。
- **只读核验与生命周期终态**（`memshell::verify_absent` / `classify_cleanup_failure`）：
  - 卸载后只读 ping 确认：不再响应或 HTTP 404/410 → `VERIFIED_REMOVED`；
  - 仍响应 pong → `CLEANUP_FAILED_MANUAL_REQUIRED`（命令返回错误，不标绿）；
  - 连接失败 / 非 404 异常 → `INSTANCE_TERMINATED_UNVERIFIED`；
  - 卸载指令本身失败：传输层失败 → `INSTANCE_TERMINATED_UNVERIFIED`，其余 →
    `CLEANUP_FAILED_MANUAL_REQUIRED`；
  - `php_fcgi` 零落盘直接 `VERIFIED_REMOVED`；`memshell_check` 不再把终态降级为 `stale`。
- **多实例维度**：迁移 v13 给 `memory_shells` 增加 `instance_id` 与
  `lifecycle_verified_at`；实例标识从 probe 的 `POD_NAME / K8S_POD_NAME /
  HOSTNAME / HOST_NAME / SERVER_ADDR / SERVER_NAME` 提取（缺省 Shell id）；
  新增 `memshell_instances` 命令按实例列出句柄。
- **Dry-Run 门禁（本地）**：`validate_payload_contract` 在写入 PHP / ASPX 载荷前
  校验长度、`DSW_MEM:` 响应契约与禁用动态执行特征（`eval(` 等）。
- **原始文件备份**：`php_user_ini` 的 `previous_ini` 继续随句柄 artifact 保存
  （`uninstall_via_files` 还原兜底）。
- **文档**：`docs/16-P6-载荷工坊生命周期.md`。
- 测试：幂等查重、终态映射、清理失败分类、实例标识提取、Dry-Run 载荷契约；
  后端 281 项单测通过。
- 说明：微桩 + 按需模块编译、AST/字节码多态、Java 深层锚点与字节码备份、
  同版本容器 Dry-Run、多副本自动发现、原 `.user.ini` 自动回写尚未实现（见 docs/16）。


### 新增（P5 独立隧道核心，2026-12-29）

- **隧道复用帧**（`src-tauri/src/tunnel/frame.rs`）：24 字节头（version / type /
  tunnel_id / stream_id / seq / payload_len）+ 载荷，上限 64 KiB；支持流式
  `read_frame` / `write_frame`；非法版本 / 类型 / 超长 / 截断帧均拒绝。
- **多路复用状态机**（`tunnel/mux.rs`）：`MuxEngine` 支持 OPEN → OPEN_OK、DATA、
  WINDOW_UPDATE、HALF_CLOSE（FIN）、RESET（RST）、HEARTBEAT；每流发送/接收窗口
  背压、半关闭双向语义、并发流上限（超限回 RESET）、关闭/重置即移除流。
- **载体探测与降级**（`tunnel/carrier.rs`）：`CarrierProbe` → 全双工 → 半双工
  分块 → 双信道 → 短轮询；心跳按空闲阈值钳制（5–60s）、单帧按请求体上限钳制
  （1–64 KiB）。
- **会话与配额**（`tunnel/mod.rs`）：`TunnelSession` 提供 TTL（5–3600s）、
  并发流上限、令牌桶带宽限速（0 = 不限速）、流量/流统计；`open_tunnel` 走策略
  网关 `tunnel.open`（云元数据对端被拦截）。
- **账本**：`tunnel.open` 记 `PENDING → COMMITTED`；`TunnelSession::close` 追加
  `tunnel.close`（`TUNNEL_CLOSED`），detail 含 bytesSent / bytesReceived /
  framesSent / streamsLeft 等统计。
- **命令**：`tunnel_select_carrier(probe)`；策略 `KNOWN_OPS` 补 `tunnel.close`。
- **文档**：`docs/15-P5-独立隧道与载体降级.md`。
- 测试：帧往返/畸形拒绝、8 路并发流收发、窗口背压与恢复、FIN / RST / 无残留、
  流控越界、载体降级、带宽限速、TTL、开闭账本与哈希链；后端 277 项单测通过。
- 说明：**真实 WebShell 载体（stub 隧道端点）、本地 SOCKS5 出口、C2 邮箱中继、
  LB 亲和、活跃隧道注册表尚未接线**（见 docs/15 第 3 节）。


### 新增（P4 信道拟态 Spike，2026-12-29）

- **传输抽象**（`protocol/transport.rs`）：`HttpTransport` / `TransportRequest` /
  `TransportResponse`、`ReqwestTransport`（当前栈）、`send` / `send_with`；
  内存马 HTTP 通道改走该 trait，为后续接入指纹栈留出唯一替换点。
- **流量画像编译器**（`src-tauri/src/mimicry/`）：
  - HAR → `TrafficProfile`：路由（数字/UUID/长 hex 段折叠为 `{id}`）、
    Header 名顺序（按平均位置）、安全白名单 Header 常见值、Content-Type、
    请求/响应体积分布与 HAR 耗时分布；Cookie / Authorization 等值永不入库；
  - OpenAPI 3 / Swagger 2（JSON / YAML）→ 路由白名单与 Content-Type；
  - 画像带 schema 版本、canonical JSON SHA-256 哈希，存 `traffic_profiles`
    （迁移 v12，按 Shell 唯一）。
- **节拍与分片计划**（`mimicry/shape.rs`）：确定性 xorshift64* 抖动
  （`uniform` / `poisson`，界内可复现）、按权重路由轮转、按画像 p95 自适应分片
  （512 B–64 KiB）；`chunk_plan` 经 300 轮随机总长/块长覆盖性与连续性测试。
- **指纹基线与能力报告**（`mimicry/fingerprint.rs`）：Chrome HTTP/2 SETTINGS、
  伪头部顺序、Header 顺序与 TLS 基线规格；当前 `reqwest + rustls` 栈如实标注
  `ja3Ja4Control=false / http2SettingsControl=false / http3=false / parityVerified=false`，
  并列出候选栈（`wreq`、`impit`、`boring+h2+quinn`）。
- **新命令**：`mimicry_import_har`、`mimicry_import_openapi`、`mimicry_get`、
  `mimicry_list`、`mimicry_remove`、`mimicry_plan`、`mimicry_fingerprint_status`。
- **P4 spike 报告**：`docs/14-P4-信道拟态与纯Rust指纹可行性.md`。
- 测试：HAR/OpenAPI 解析、敏感 Header 值不落画像、抖动界内与确定性、加权路由
  分布、分片随机 fuzz、画像存储往返、传输 trait 可替换；后端 260 项单测通过。
- 说明：**JA3/JA4、HTTP/2 帧序与 HTTP/3 尚未达标**（需要 BoringSSL 构建链，
  本机缺 `cmake`/`ninja` 未验证 `wreq`）；按 docs/13 §1.1 暂不触发 Go 复评。
  报文 Schema / 熵与分布阈值预检留待 P4 第二阶段。


### 新增（P3 强类型原语层，2026-12-29）

- **统一原语入口**（`src-tauri/src/ops/`，Tauri 命令 `op_invoke`）：
  - 所有返回均为 `OpEnvelope`：`status / error_code / execution_mode / risk_tier /
    trust_level / data / meta`（`truncated`、`next_cursor`、`spill_artifact_id`、
    `duration_ms`、`total_estimated`、`scanned_files`、`scanned_bytes`、
    `budget_exhausted`、`job_id`）；
  - 错误也走结构化错误码（`RASP_BLOCKED` / `PERMISSION_DENIED` /
    `RESOURCE_BUDGET_EXCEEDED` / `RATE_LIMITED` / `INSTANCE_LOST` /
    `POLICY_DENIED` / `HUMAN_APPROVAL_REQUIRED` / `CANCELLED` /
    `NOT_SUPPORTED` / `TIMEOUT` 等），拒绝信封保留策略网关原始 JSON；
  - 原语：`fs.list`（游标分页）、`fs.read`（偏移 / 上限 / 旁路落盘）、
    `fs.grep`（glob + 正则 + `max_matches` / `max_scan_bytes` / `max_files` /
    `max_depth` / `timeout_ms`，可续游标，预算耗尽即停）、
    `db.query`（策略门禁 + 游标分页）、`net.probe`（原生 TCP 并发探测 +
    Workspace scope 授权 + 云元数据策略拦截）、`net.http_req`（scope/策略 +
    大响应旁路）、`artifact.inspect` / `artifact.grep`（纯本地、零目标流量）、
    `job.status` / `job.cancel`。
- **旁路工件库**：迁移 v11 新增 `spill_artifacts` 表；大结果（grep >25 条、
  read >16 KiB、HTTP 响应 >64 KiB 或显式 `spill`）只回句柄 + SHA-256 + 尺寸 +
  预览头，单工件上限 8 MiB；后续在本地用 `artifact.grep` / `artifact.inspect`
  反复筛选。
- **异步任务票据**：`op_jobs` 表 + 进程内取消旗标；`OpRequest.asyncExec = true`
  返回 `job_id`，worker 完成后写回结果信封；`job.cancel` 置取消旗标（`fs.grep`
  在文件/行间检查并返回 `CANCELLED`）；启动对账把遗留 queued/running 标为
  `interrupted`。
- **策略归一化**：目标主机提取支持 `targets[]` 多目标；默认策略包的云元数据
  阻断规则覆盖 `net.probe`；`KNOWN_OPS` 新增 `net.probe`。
- **存储迁移 v11**：`spill_artifacts`、`op_jobs`。
- 测试：分页与游标校验、grep glob / 续检索去重 / 预算耗尽 / 取消、
  spill → 本地 artifact grep（无 session）、`net.probe` 本地开放端口、
  云元数据策略拦截、`net.http_req` 策略信封、job 生命周期与取消；后端 241 项单测通过。
- 说明：`fs.grep` 目前在控制面完成匹配过滤（经协议原生 list/read，只回命中摘要，
  `execution_mode = client_pushdown`），stub 内建服务端 grep 留待后续协议扩展；
  策略 `CLAMP` 仍只记录裁决，原语自身硬上限已强制生效。


### 新增（P2 防御画像探针，2026-12-29）

- **防御画像模块**（`src-tauri/src/profile/`，schema v1，canonical JSON + SHA-256 哈希，默认 TTL 600 秒）：
  - **T0**：连接 / 探活成功时由协议探测回包自动派生（纯内存，不额外发包）——识别 PHP 扩展级
    RASP、`disable_functions` 全禁执行函数、Java agent / LD_PRELOAD 选项线索；
  - **T1**：显式刷新时经协议原生 `read_file` 读取 `/proc/self/{maps,status,cgroup,mountinfo,environ}`
    （单文件预算 256 KiB），识别 RASP/EDR 库、只读根、Seccomp、容器、LD_PRELOAD；
    原始文本只在派生时存在，不落库；
  - **T2**：主机全景（列 `/proc` 最多 32 个进程的 `comm` 匹配 EDR 进程名），默认策略包
    `hitl_t2_host_probe` 规则强制人工审批后执行；
  - 蜜罐 / 欺骗信号打分：canary token 域 +50、honeypot/canary/decoy 等标记 +30（封顶 100）；
    `deception_score >= 65` 立即把策略网关置为全局 `FROZEN`；
  - 全模块零子进程（测试断言源码不含进程派生调用）。
- **策略网关消费画像**（`policy::evaluate_with_profile`）：
  - 画像缺失 / TTL 过期 → L2/L3 操作收紧为 `HITL_REQUIRE`
    （`DEFENSE_PROFILE_UNKNOWN` / `DEFENSE_PROFILE_EXPIRED`）；
  - RASP / 执行被钩住 → 拒绝 `os.exec` / `memshell.exec`（`RASP_EXEC_LOCKED`，给出安全替代原语）；
  - 只读根 / FIM → 拒绝磁盘写原语（`FS_WRITE_LOCKED`）；
  - 未知防御迹象（未归类的 `LD_PRELOAD` / `-javaagent`）→ 升级为 `HITL_REQUIRE`
    （`UNKNOWN_DEFENSE_DETECTED`）；
  - 蜜罐高分 → `SUSPECTED_HONEYPOT_OR_IPI` 并全局冻结。
- **异常反馈触发复探**：协议返回 403 / 429 / 502 时自动把该目标画像置为过期并写账本
  `profile.anomaly`；下一次高危操作必须刷新画像或人工审批。
- **账本**：迁移 v10 增加 `defense_profiles` 表与 `ledger_entries.defense_profile_hash` 列；
  画像刷新写 `profile.refresh` 账本记录（含画像哈希）；P1 旧记录的哈希保持不变（空哈希字段跳过序列化）。
- **命令**：`profile_probe`（T0/T1/T2）、`profile_get`、`profile_list`、`policy_set_circuit`。
- 测试：T0/T1/T2 派生与 fixture 采集、蜜罐冻结、TTL 收紧、RASP / 只读锁、未知防御升级、
  异常置旧、账本哈希链；后端 227 项单测通过。
- 说明：FIM 专项识别与延迟基线突变检测尚未实现（分别留给后续阶段）。


### 新增（P1 策略网关与哈希链账本，2026-12-29）

- **确定性 OPSEC 策略网关**（`src-tauri/src/policy/`，默认包 `policy/default.yaml`）：
  - 未注册操作一律拒绝（Fail-Closed）；规则按 `priority` 从高到低匹配受限声明式谓词
    （op / caller / 路径前缀 / SQL 读写 / 目标主机 / CIDR），无匹配走 `default_action`；
  - 参数规范化：路径（百分号解码、反斜杠归一、消解 `.`/`..`）、SQL 读写分类（多语句按写）、
    目标主机 CIDR（`ipnet`）；canonical JSON 后 SHA-256 作为参数摘要；
  - 裁决信封含 `decision / policy_id / reason_code / safe_alternatives / circuit_state`；
  - 审批票据绑定 `(op, target, params_digest)`，120 秒 TTL、一次性消费；
    GUI / MCP / Playbook / CLI 共用同一队列（MCP 原有的执行级确认已迁入该队列）；
  - 熔断三态（NORMAL / DEGRADED / FROZEN）与每目标噪声预算（滑动窗口，L1/L2/L3 加权）；
  - 默认包：拦截云元数据地址（169.254.0.0/16、`metadata.google.internal` 等，用于
    `net.http_req` / `tunnel.open`）；对 `/etc/shadow`、`/etc/sudoers`、K8s ServiceAccount
    目录等敏感 Tripwire 路径写入要求人工审批。
  - 首期覆盖：命令执行、文件写/上传/分块写/删除/重命名/建目录/改时间、`db_query`、
    内存马注入/执行/卸载、`http_send`、代理链、功能插件、剧本（含逐步）、批量编排、
    CLI 的 exec/fs write/db/playbook、交互式 PTY；审批参数含文件内容 / 请求体摘要。
- **哈希链审计账本**（`src-tauri/src/ledger.rs`，`storage.rs` 迁移 v9 `ledger_entries`）：
  - 追加式存储，每行带 `prev_hash` / `entry_hash`（SHA-256，含序号与时间戳）；
  - 意图先行：执行前写 `PENDING`，执行后追加 `COMMITTED` / `FAILED`（同 `op_id`）；
    拒绝与待审批分别写 `DENIED` / `HITL_REQUIRED`；启动时对遗留 `PENDING` 追加 `IN_DOUBT`；
  - 账本只落操作名、目标、路径提示与参数摘要，不落命令/SQL/凭据原文；
  - 新增命令 `policy_status`、`policy_pending_approvals`、`policy_resolve_approval`、
    `ledger_list`、`ledger_verify`。
- 测试：策略优先级、规范化绕过、审批摘要绑定与一次性、熔断/噪声、篡改检出、
  Playbook 路径的 HITL 拦截与 PENDING→COMMITTED 链校验；后端 212 项单测通过。
- 说明：`CLAMP` 目前只记录裁决不做参数改写（真实钳制随 P3 原语层落地）。


### 新增（AEAD 多语言，2026-10-20）

- **JSP / ASP.NET / Python / Node 的 AEAD stub**（编码器 `native_aead` 不再只有 PHP）。
  四者与 PHP 版逐字节互操作：HKDF-SHA256（盐 `dosword/aead/v2`、info `dsw2`）派生密钥、
  AES-256-GCM、帧 `base64(nonce[12] ‖ seq[8] ‖ ct ‖ tag[16])`、
  AAD `"dsw2" ‖ 方向 ‖ seq`、连接 sid = nonce 前 8 字节，按 sid 维护防重放窗口。
  - JSP：`javax.crypto` GCM（`GCMParameterSpec`，128 位 tag），`DSW_SEEN` 按 sid 记序号
  - ASPX：**纯托管**实现（ECB 原语 + CTR + GHASH + GCM tag），.NET Framework 与 .NET 6+
    均可运行——不使用 `AesCryptoServiceProvider` / `RNGCryptoServiceProvider`
    （在 .NET Core / Linux 上抛 PlatformNotSupported）
  - Python：`cryptography` 的 `AESGCM`（缺失时给出明确错误），防重放状态按 sid 落临时目录；
    解码失败返回**可解密的错误帧**，不再 404 / 空响应（此前表现为客户端 JSON 解析失败）
  - Node：原生 `crypto` 的 `hkdfSync` + `aes-256-gcm`
  - IKM（`SHA256(密码)` 的十六进制）与 PHP 一致以 **XOR 形式嵌入**，stub 中不出现明文
  - 经典 ASP（VBScript）无内置 AES-GCM：`native_aead` 明确拒绝并说明原因
- 客户端：`src-tauri/src/protocol/jsp.rs` 按编码器选择载荷编码器
  （`native` → XOR、`native_aead` → `AeadSession`），AEAD 会话状态随连接建立。
- 测试：
  - Node / Python：真实服务端到端往返（连接 / 命令 / 文件 / 分块）+ 重放拒绝
  - JSP / ASPX：**密码学互操作**测试——把 stub 的 `<%! %>` / `<script runat="server">`
    声明块与页面脚本片段抽出，用 `javac` / `dotnet` 编译成普通程序运行，验证
    「Java/C# 解 Rust 帧、Rust 解 Java/C# 帧、重放被拒」，无需 servlet 容器 / IIS
  - JSP / ASPX 的 NATIVE（XOR）变体做编译期校验（与 AEAD 变体共用同一模板）
  - SDK：AEAD 语言矩阵测试（四种语言可生成、经典 ASP 拒绝、IKM 不明文）

### 修复（AEAD 多语言，2026-10-20）

同批工作中暴露的 JSP / ASPX 模板缺陷——此前**没有任何测试能发现**（无容器、无编译检查）：

- JSP 声明块反斜杠被双重转义（生成的 Java 根本无法编译）、
  `String out` 遮蔽 JSP 隐式 `out` 对象、声明块末尾多一个右花括号
- ASPX 声明块反斜杠双重转义；NATIVE 变体的 `\n` 未转义为真实换行（语句挤在一行）
- JSP / ASPX 的 `separator` 字段转义错误，产出**非法 JSON**（探针响应解析失败）
- ASPX 的 GCM 计数器从 0 起算（应为 J0+1），导致 tag 校验通过但明文是乱码

### 新增（2026-10-21）

- **ASP.NET 持久化形态 `aspx_global`**（`Global.asax`，收进内存马面板）：
  - 定位：**文件型持久化，不是内存马** —— 收进面板是因为它与 `php_user_ini` 解决同一
    问题（每次请求都经过），且同样**可卸载**
  - 安装：先列举目标目录确认**不存在** `Global.asax`（覆盖会毁掉应用，列举失败也中止，
    不猜）；写入后立即 ping 验证
  - 卸载：载荷收到 `uninstall` 时**删除自身**，ASP.NET 检测到文件变化会重启应用域，
    代码随即失效（不像 PHP 有 `user_ini.cache_ttl` 缓存窗口，故不需要两阶段）
  - 载荷是参数化分发器（ping / exec / uninstall），令牌等长逐字节比较不打早退；
    有测试断言载荷**不含**动态编译 / eval 类入口
  - **验证状态**：本仓库没有 Windows/IIS 靶场，运行时行为**未经实机验证** ——
    README、面板提示与 `aspx.rs` 模块文档均已如实标注
  - 顺带把内存马的通用 HTTP 通道（请求头、`DSW_MEM:` 响应格式）从 `php.rs` 移到
    `memshell/mod.rs`，三种形态共用一套传输层

### 安全（2026-10-21）

- **插件「禁用」改为后端强制执行**：此前禁用只在前端把插件从列表里过滤掉，
  MCP 工具与 Playbook 照样能调用被禁用的插件 —— 等于没禁。
  - 禁用名单进 `AppSettings.disabled_plugins`（旧版 localStorage 名单在设置页一次性迁移）
  - GUI / MCP / Playbook 三条执行路径统一过 `ensure_plugin_enabled` 门禁
  - MCP 的 `dosword_plugins_list` 不再列出禁用插件（调用了也会被拒，列出来只会诱使模型尝试）
  - 设置页的开关**立即落库**（不能等「保存」，否则界面显示已禁用、后端仍可执行）
  - 测试：门禁单测、Playbook 路径（不建会话也能先拿到「已禁用」）、旧设置 JSON 兼容

### 工程化（2026-10-21）

- **终端配色收敛到 `lib/termTheme.ts`**：`Terminal` / `ForwardTerminal` /
  `NativePtyTerminal` 此前各写一份主题；其中 `NativePtyTerminal` 只写了
  background / foreground / cursor 三色，同一个应用里 ANSI 输出配色不一致。
  现在三处共用同一份 18 色主题。

### 依赖（2026-10-21）

- **rustls-webpki 0.103.15 → 0.103.16**（RUSTSEC-2026-0382）：证书校验可能接受本应被
  拒绝的中间证书
- **webpki-roots 1.0.9 → 1.0.10**（RUSTSEC-2026-0381）：内置根证书信任了被吊销的
  emSign 中间 CA
- **lru 0.12.5 → 0.19.0**（RUSTSEC-2026-0253 / RUSTSEC-2026-0002）：`pop()` 的 panic
  安全性与 `IterMut` 的 Stacked Borrows 违规。本项目只用 `new/get/put/iter`，且 release
  档 `panic = "abort"`，实际风险很低，但升级无 API 变化，顺手消掉
- **CI action 全部按提交 SHA 固定**（9 个 action）：tag 可被上游移动，SHA 不可 ——
  供应链加固。升级步骤写在两个 workflow 文件头部。顺带把 `release.yml` 里两处
  `dtolnay/rust-toolchain@stable` 改回 `1.98.1`（远端重写 release.yml 时把之前的钉版本丢了）

### 安全（2026-10-21）

- **连接密码与 MCP 令牌加密落库**（AES-256-GCM，`enc:v1:` 前缀，AAD 绑定字段名）：
  - 主密钥优先存系统钥匙串（Linux Secret Service / Windows Credential Manager /
    macOS Keychain）；无桌面会话的服务器、CI、容器回落数据目录内的 `master.key`（0600）
  - 旧版本遗留的明文在打开数据库时**自动迁移**；空值不加密（「未设置」是有意义的状态）
  - 并发首次启动（桌面端与 CLI 同时）以最终读到的密钥为准，避免一方解不开另一方的密文
  - 测试：加解密往返 / AAD 字段绑定 / 换 key 与篡改被拒 / 密钥文件权限 0600 /
    落库为密文且不含明文 / 旧明文迁移 / 改密码以外字段不得二次加密 / 令牌落盘加密
  - 存储层只改「落盘形态」：导出与备份仍为明文（可移植性优先），MCP 脱敏层照旧

### 新增（2026-10-20）

- **文件管理器压缩 / 解压入口**：右键菜单新增「压缩为 ZIP」与「解压到此处」
  （仅 .zip 条目显示），走既有的插件机制：
  - 压缩复用内置 `zip` 插件（PHP ZipArchive / 非 PHP 系统 `zip`）
  - 新增内置 `unzip` 插件：PHP 侧逐条目校验后解压，**拒绝绝对路径与 `..` 条目**
    （zip-slip），跳过数回传并在前端明确提示「有 N 个条目被跳过」，避免
    「看着成功但少文件」；非 PHP 走系统 `unzip`，路径参数照旧过 `validate_path_arg`
  - 测试：`unzip_payload_guards_against_path_traversal`（载荷含两类穿越判定与转义）、
    `unzip_non_php_command_validates_paths`（shell 元字符被拒）、
    `real_php_zip_and_unzip_plugins`（真实 PHP：打包 → 解压 → 内容校验，且断言正常
    归档的跳过数为 0）；本机 php 无 ZipArchive 时显式跳过而非误报失败

### 性能与规模化（2026-10-20）

- **Shell 库改为服务端分页 + 过滤**（此前每次打开看板/详情都拉全量 Shell，含明文密码）：
  - `dashboard()` 不再返回全量 `shells`，改为 `shellStats` 聚合（总数 / 在线数 /
    最近连接时间 / 全部标签 / 各 Workspace 计数）；迁移 v8 补
    `idx_shell_workspace_created` 支撑「按 Workspace 过滤 + 按创建时间倒序翻页」
  - 新增 `query_shells`（关键字匹配 name/endpoint/runtime/tags + Workspace/标签/状态过滤，
    排序 `created_at DESC, id` 保证翻页不重不漏；通配符按字面量转义），返回**无密码**的
    `ShellSummary` 分页结果
  - 新增 `get_shell`（编辑表单按 id 取完整配置）、`list_shell_summaries`（目标选择器）
  - 前端：看板列表改服务端分页（关键字 250ms 防抖、筛选变化回第一页、越界页自动收敛、
    批量探测按同一组条件从服务端取回并说明 500 上限）；4 个选择器视图与 Shell 详情页
    不再拉看板
- **批量导入改为单事务**：`import_shells` 此前全程持库锁、逐条 `create_shell`
  （每条一次事务 + fsync）；现在锁外逐条校验、单事务批量写入（N 条插入 + N 条审计
  一次 fsync）。顺带修掉「同一批里重复出现的 endpoint 会都导入」——去重现在覆盖批内重复。
  **语义变化**：任一条插入失败则整批回滚（避免半截导入后重试全被判重复）。
- **锁序修正**：`connect_shell_impl` / `disconnect_shell_impl` / `run_feature_plugin`
  三处曾在持全局会话锁期间访问数据库（`disconnect` 与 `plugin.run` 更是在锁内写审计 +
  fsync）。改为短锁取参、锁外写库，并把「两把锁不得同时持有」写进 `AppState` 文档。

### 工程化（2026-10-20）

- **前端接入 vitest**（此前零测试）：`vitest.config.ts`（jsdom 环境，与生产构建配置分离）+
  `pnpm test` / `pnpm test:watch`，CI 前端 job 增加「前端单测」步骤。
  首批 3 个文件 36 个用例：
  - `src/shells/encoders.test.ts` —— 编码方式分类（与后端 `session_mode_for` 同义）、
    `protocol_params` 的容错解析与生成（默认值不写入、参数名/头名只对 NATIVE 生效、
    额外请求头去空白与 CRLF 处理）、build↔parse 往返
  - `src/theme.test.ts` —— 主题读取/回落/`data-theme` 写入
  - `src/components/common.test.tsx` —— 错误边界（捕获后不白屏、重试恢复）、
    Metric 数字补零、ErrorBanner 空消息不渲染、向上展开的每页条数选择器交互
- **发布流程工具链钉版本**：`release.yml` 原用浮动的 `dtolnay/rust-toolchain@stable`
  （注释还写着「版本来自 rust-toolchain.toml」，但 `@stable` 会绕过它），现与 ci.yml /
  `rust-toolchain.toml` 统一为 `1.98.1`；三处一起升级的约定已写进 `rust-toolchain.toml`。

### 新增

- **MCP 服务端**（`src-tauri/src/mcp/`，cargo feature `mcp` 默认开启）：把 DoSword 能力
  以 MCP 工具暴露给 Claude Desktop / Cursor 等 AI 客户端
  - 传输：Streamable HTTP，仅绑定 `127.0.0.1`，Host 校验限定回环（防 DNS rebinding），
    请求体上限 1 MiB，`CancellationToken` 优雅停机
  - 鉴权：`Authorization: Bearer <64 hex>`，常量时间比较；令牌由 getrandom 生成、
    可轮换、UI 掩码、任何工具输出中不出现
  - 能力分级：read（默认开）/ write / exec（默认关），逐级在设置页授权
  - 执行级**人工确认**：返回待批准 id，GUI 批准后 120 秒内同参数重试才生效（一次性）
  - 23 个工具：Workspace/Shell/会话/设置/协议/插件/编码器/审计查询、目录列表、
    偏移分块读文件、会话连接与断开、写文件/建目录/重命名/删除/改时间戳、
    数据库探测与查询（含只读语句自动分级）、命令执行、插件运行、生成 stub
  - 治理：每次调用写审计 `mcp.<tool>`（success/denied/error/pending）、最近调用环形缓冲
    （设置页可见）、滑动窗口限流（默认 120 次/分）、并发 4、单调用超时、结果 256 KiB 截断
  - 脱敏：Shell 列表改 `ShellSummary`（无密码，仅 `hasPassword`）、设置视图清空
    `mcpToken` 并掩码代理地址
  - 新增命令：`mcp_status/start/stop/rotate_token/recent_calls/clear_log/
    pending_approvals/resolve_approval`；设置页新增「AI / MCP」页签
    （状态、端口、令牌、三级开关、确认模式、客户端配置一键复制、待确认操作、调用日志）
  - 新增底层命令 `read_chunk`（与 `write_chunk` 对称的偏移读，返回 `FileChunk`）
  - 资源与提示词：`dosword://shells` / `dosword://sessions` / `dosword://audit/recent`
    三个只读资源（经脱敏层、审计详情截断）与提示词 `dosword_guidance`
    （授权边界、三级权限、执行级确认流程、安全用法）；`get_info` 已宣告 resources/prompts 能力
  - 明确不暴露：Workspace/Shell 增删改、插件安装、改设置、本地文件读写、`http_send`、PTY
  - Java 内存马载荷（S4 第二步）：真实编译的 `dsw.TokenFilter`
  （`payload/TokenFilter.java`，javac 21 以 `-source/-target 8` 编译，4453 字节）——
  只认 `X-DSW-TOKEN`（逐字符异或比较）、令牌不符**必须** `chain.doFilter` 放行、
  支持 `ping` 与 `exec`（命令走 `X-DSW-CMD` base64，不落盘）；字节码 base64 内嵌于
  `memshell/java_payload.rs`，由 `scripts/gen_java_payload.py` 生成（编译期用最小
  servlet stub，stub 不入库）。`cargo test` 有两条护栏：源码 MD5 与内嵌常量不一致即失败
  （防「改了 Java 忘了重新生成」）、字节码必须是合法 `CAFEBABE` 且类名可检索。
  注册/卸载（`StandardContext` 反射）仍未实现，故不进 `memshell_capabilities`- Java 内存马前置通道（S4 第一步）：新增 `memshell/java.rs` —— 一次性页面模板
  （只认 `X-DSW-TOKEN`，逐字符异或比较防时序/前缀泄露，`op=ping` 与 `op=remove` 自删除）、
  由 token 派生的不可预测页面名、路径拼接；4 个单测覆盖令牌门禁、自删除、占位符替换
  与字面量转义。**刻意不含注入逻辑**：Filter 注入需要构建期内嵌已编译字节码 +
  全新实例可卸载 + 容器 E2E，且模板里连 `addFilterMap`/`defineClass` 都断言不出现，
  避免留下"看着能用实际没验证"的踏脚石。该形态不进 `memshell_capabilities`- 录制入口（S2 续）：请求调试页「底层交互日志」顶部新增录制工具条——按 endpoint 选目标、
  填 `.jsonl` 路径、开始/停止/回放，回放结果就地展示帧数与漂移明细；页面挂载时同步
  一次「正在录制」状态，刷新后按钮状态不丢- 会话录制与离线回放（S2，核心闭环）：新增 `protocol/recorder.rs` —— 按
  `protocol_id|endpoint` 归档、JSONL 一行一帧、密码经 `reqlog` 同一套规则脱敏、
  **不落任何密钥**；JSP `form_call` 埋点（未开启时零开销）；命令
  `recording_start/stop/status/replay` + 前端 api 封装。回放只重跑
  「外层 JSON → data → gunzip」并比对长度，用于发现传输层漂移；明文解密兼容性
  仍由既有单测与真实往返覆盖。PHP `native_call`/会话通道的埋点与调试页入口留待下一步- 发布（S3）：`release.yml` 增 `desktop` job（tauri-action，三平台安装包，未签名可直接产出；
  配置 `TAURI_SIGNING_PRIVATE_KEY` 后自动签名）+ `guard` job（tag 与版本不一致时后续
  job 全部不跑），CLI job 改为 `needs: guard`。手动触发只产 artifact、不碰 Release，
  tag 触发创建草稿 Release- 工程化（P4 续）：新增 `deny.toml` 与 CI `cargo-deny`（许可白名单 / 来源限制 / 重复版本 /
  yanked 依赖），首次运行即发现 wasmtime 49.0.3 的两条公告——因 crates.io 尚无修复版本
  （49.0.4 / 48.0.7 未发布稳定版），暂以带原因的 `ignore` 记录，解除条件写在配置里；
  新增 `scripts/check-version.mjs` 与 CI 版本一致性检查（package.json / Cargo.toml /
  tauri.conf.json / 发布 tag 四源对齐）；给 4 个 workspace 成员补 `license = "MIT"`；
  `export_shells` / `get_settings` 改为异步命令，不再在主线程取库锁- MCP 工具面补全（P2）：工具数 23 → 33 —— 内存马 `memshell_list/check/capabilities`（只读）、
    `memshell_install/uninstall`（执行级）、`proxy_chain_list`（只读）、`proxy_chain_start/stop`（写入级）、
    `heartbeat_sessions`（只读）、`run_playbook`（执行级）；README 工具表同步更新
  - `cargo build --no-default-features` 可完全裁掉 MCP 模块与 rmcp/axum 依赖树

### 修复（PHP 通道对齐，2026-10-19）

PHP 侧此前是「三条通道、三套能力」：同一个目标换个编码方式就少一半功能。
本轮把三条通道对齐到同一份实现，并把每个编码器纳入真实 `php -S` 往返测试
（测试随即暴露出下列**实际缺陷**，不是理论风险）：

- **8 个 legacy 编码器（`base64` / `xor_base64` / `char` / `php_obfuscate` /
  `php_stream` / `xor_body` / `des` / `xor_session`）全部不可用**：
  `business_php_stub` 与 `xor_body` 模板各有一段「执行器降级」覆盖 `$_g[0]`，
  而该槽位属于调用方传入的第一个符号（`base64_decode` / `openssl_decrypt`）——
  解包时去调用 `shell_exec(密文)`，响应恒为 `{"code":200,"rule_size":0}`，
  客户端报「响应中未找到协议帧」。（session 模板此前修过同一个坑，这两处漏了。）
- **legacy 通道没有分块能力**：legacy 的 probe 不返回 `info` 表 → `ChunkedTransfer`
  取不到 → 分块上传/下载一律被拒（旧 stub 上的大文件传输等于不可用）。
- **数据库能力三条通道不一致**：legacy 只列 mysql/pgsql 的库且**显式拒绝 redis**，
  分阶段通道只有 mysql/pgsql/sqlite（无 mssql/oracle/redis）。现统一 6 驱动，
  由 stub 端实现（`php_impl::PHP_DB_PROBE_IMPL` / `PHP_DB_QUERY_IMPL`）。
- **命令降级链只有 NATIVE 有**：session / legacy 硬用 `@shell_exec`，
  目标禁用 `shell_exec` 时命令通道直接死。现三条通道共用 `PHP_EXEC_IMPL`
  （`shell_exec` → `exec` → `system`/`passthru` → `popen`；全部被禁用时返回
  明确错误而不是静默空输出）。legacy 通道同时补上 `cd` 前缀与 cwd 跟踪。
- **能力协商只上报不使用**：`session_probe` 的 `capabilities` 恒为 `None`，
  客户端只看 `ChunkedTransfer` 一个标志。现 `db` / `exec` / `gzip` / `chunked`
  统一走 `require_capability()`：旧 stub（未上报）保持 v1 行为，
  明确上报但缺项时精确拒绝并提示重新生成 stub。
- **登记/编辑 Shell 无法设置 `session:true`**：生成器有「分阶段载荷」开关且提示
  "需与连接端一致"，登记表单却没有该字段，`update_shell` 也不接受协议参数 ——
  生成 session stub 后按 UI 登记必然连不上（只有 `xor_session` 编码器能进该通道）。
  现表单可改编码方式 / 盐 / session，`update_shell` 支持协议参数，
  并在保存时校验未注册的 encoder id。
- **前端数据库「预览」硬编码反引号 + `LIMIT`**：pgsql / mssql / oracle 上点表名必报错。
  现按驱动分派标识符引号与分页语法（MSSQL `TOP 100` / Oracle `FETCH FIRST 100 ROWS ONLY`）。
- **gzip 压缩位置修正**：NATIVE 通道原先把 gzip 放在**加密之后** —— 密文是高频熵
  数据，只有 XOR 变体因周期性偶有收益，AES / ChaCha20 / Rabbit 下几乎压不动，
  「gzip 传输压缩」设置形同虚设。现改为**加密前**压缩：请求走
  `{"z":1,"d":"base64(gzip(内层 JSON))"}` 信封、响应在加密前 gzip（客户端按魔数识别）。
  新增能力位 `gzip_plain` 区分新语义；旧 stub 继续走原密文层压缩路径，行为不变。
- **P1 的目录列表 `stat` 合并只在 legacy 模板生效**：默认 NATIVE 与 session 仍是每项
  `is_dir` + `filesize` + `filemtime` + `fileperms` 四次调用。现三条通道统一单次
  `stat()`（`is_dir` 由 `mode` 判定），顺带消除 stub 里明文的 `fileperms(`。
- **session / legacy 通道的敏感函数名全部改经运行时符号表**：命令执行五函数、
  `base64_*`、文件读写/列举/删除/重命名/建目录/改时间戳、`fopen`/`fseek`/`fread`/
  `fwrite`/`fclose`、`stream_socket_client`、`preg_split`、`gzdecode`/`gzencode`
  以及 `eval` —— 代码里只出现 crc32b 哈希与索引，运行时从 `get_defined_functions()`
  反查；符号表随处理器/载荷自带，不依赖目标上已部署 stub 的版本（旧 stub 也没有新索引）。
  回归测试：`session_handler_and_shared_impl_have_no_plain_sensitive_names`、
  `legacy_channel_payloads_have_no_plain_sensitive_names`（后者从请求调试环缓冲
  取真实载荷断言）。
- 分阶段载荷的 gzip 改为**明文层**压缩（`{"n":..,"z":1,"d":base64(gzip(请求))}`）：
  密文层压缩对高熵密文收益接近零，而 base64 载荷的 33% 膨胀可以被真正收回。

### 新增（扩展与自动化 W6 · 延伸）

- **WASM 插件 UI 安装入口**：设置页「插件」可选择 `.wasm` 安装（要求同目录下有
  同名 `.wasm.json` 清单），安装前完成 id / 能力白名单 / 模块解析校验；
  卸载时同时清理 `<id>.wasm` 与 `<id>.wasm.json`；安装写审计 `plugin.install`。
- **Playbook 条件与循环**：
  - `when: { ref, equals?, not_equals? }`（`ref` 支持 `!` 取反）为假时跳过该步骤，
    报告新增 `skipped` 字段；
  - `repeat: N` 与 `foreach: { source, as }`（source 可为 `${...}` 或内联数组），
    结果聚合为 `{"iterations":[...]}`，断言逐轮检查；上限 1000；
  - 变量替换支持内嵌插值（`echo ${item.name}`）与无点引用（`${item}`）。
- **CLI 高级参数**：`--proxy <url>` / `--timeout <secs>` / `--tls-verify` 通过
  运行期设置覆盖生效（不写回数据库，AppState 新增 `settings_override`）；
  `stub generate --out <file>`；`--json` 输出补充 `bytes` / `path`。
- 测试：`when` 跳过/真值/取反、`repeat` 聚合、`foreach` 绑定循环变量与非法 source、
  设置覆盖只影响 `effective_settings` 不写库。

### 新增（扩展与自动化 W6）

- **WASM 沙箱插件**（cargo feature `wasm`，默认开启）：插件目录下的
  `<name>.wasm` + 同名 `.wasm.json` 清单，由 wasmtime 运行。
  - 能力声明制：`fs.read`（限于插件目录内，防目录穿越）/ `http` / `exec`；
    未声明的导入**不链接**，插件在实例化阶段即失败（link-time denial）
  - 资源限制：每次执行新建 Store（状态隔离），燃料 5×10⁷、内存 64 MiB、
    宿主调用 10s 超时 / 1 MiB 结果上限
  - ABI：`memory` + `dsw_alloc` + `dsw_execute(req_ptr, req_len) -> i64`
  - `--no-default-features` 可完全裁掉 wasmtime/cranelift 依赖树
- **Playbook**：YAML 描述的批量操作序列（connect / disconnect / exec / list_dir /
  read_file / write_file / db_probe / db_query / plugin），支持 `${步骤id.字段}`
  变量替换与 `contains` / `equals` 断言；失败默认中止。动作复用命令层服务函数，
  授权范围复查、到期检查、审计与 GUI 完全一致，不依赖 MCP 服务开启。
  新增命令 `run_playbook` 与 `PlaybookReport` / `PlaybookStepReport` DTO。
- **CLI**：新增 `dosword-cli`（与桌面端同一 crate，链接同一服务层），
  子命令 `shells` / `exec` / `fs ls|read|write` / `db query` / `playbook run` /
  `stub generate`，支持 `--data-dir`（默认与桌面端一致）与 `--json`。
- 测试：WASM 插件执行 / 未声明能力拒绝 / 声明后放行 / 未知能力拒绝 / `fs.read`
  目录穿越拒绝；Playbook 解析、变量替换、JSON 子集断言、mock 协议端到端
  （connect → exec → list_dir → disconnect）与断言失败中止。

### 新增（会话层 W4）

- **心跳**：新增 `heartbeat_sessions` 命令，对全部活跃会话轻量探活
  （PHP：NATIVE / 分阶段走 `probe`，legacy 走探测模板；其它协议执行无副作用命令）。
  `SessionInfo` 增加 `lastHeartbeatAt` / `stale`；会话页每 45s 自动探活，
  掉线显示 `STALE`。心跳**不**刷新 `last_used_at`（TTL 语义不变）。
- **多路复用**：NATIVE stub 与分阶段处理器新增 `batch` 分发（单次调用与批量共用
  `__RUN__` / `<prefix>once` 分发器）；批量目录浏览优先一次往返取回全部未缓存路径。
  legacy 通道明确返回 `NotSupported`，命令层回退到原有的 4 线程并行拉取。
  新能力位 `batch`（旧 stub 不上报 → 自动回退）。
- **断点续传**：上传新增 `upload_begin` / `upload_finish` —— 按
  「会话 + 远端路径 + 源文件大小/修改时间」记录检查点，并用远端文件长度校验断点；
  下载改为写 `<目标>.dswpart` + 远端大小校验，完成后原子替换，
  `download_file` 返回 `TransferOutcome { bytes, resumedFrom }`。
- **背压**：每会话一个令牌桶（容量 120、每秒补充 40），PTY 读写与分块读写/
  上传下载**共享**；PTY 读超限返回空轮询（前端按节奏重试），写与文件操作返回
  明确错误，避免自动重试风暴。
- 测试：`real_php_heartbeat_round_trip`（三通道探活 + 目标下线后失败）、
  `real_php_batch_list_dir_round_trip`（逐项容错 + legacy 明确不支持）、
  `heartbeat_marks_stale_and_does_not_touch_last_used`、
  `token_bucket_throttles_and_refills`、`split_parent_handles_posix_and_windows_paths`。

### 新增（PHP）

- **W2 传输形态可配（Transport Profile）**：每 Shell 可在 `protocol_params.transport`
  配置请求参数名 / 鉴权头名（NATIVE 系列，须与 stub 一致）、附加查询串、
  额外请求头、表单体随机填充字节。
  - SDK 新增 `StubOptions` + `PayloadEncoder::stub_with`（默认转调 `stub`）：
    `native*` / `native_aead` 把参数名与头名烘焙进 stub；默认值即历史行为
  - 客户端三条通道统一应用查询串与额外头；NATIVE/legacy 表单体支持随机填充
  - 严格校验：参数名须为 PHP 标识符、头名须为 HTTP token（拒绝 CRLF 注入）、
    查询串须以 `?`/`&` 开头且不含空白与 `#`、填充 ≤ 4096；保存时就报错
  - 生成器与登记/编辑表单都暴露这些字段；MCP `dosword_generate_stub` 同步支持
  - 测试：`stub_with_custom_param_and_header`、`stub_options_validate_rejects_bad_values`、
    `transport_profile_validation`、`real_php_transport_profile_round_trip`
    （自定义参数名/头名连通；不匹配时必须连不上）
- `crates/dosword-sdk/src/php_impl.rs`：三条通道共用的 PHP 实现片段
  （命令 / 目录列举 / 数据库探测与查询 / redis RESP 辅助 / 环境信息表），
  由 `session_handler_matches_native_capabilities` 测试守住与 NATIVE stub 的一致性。
- 分阶段载荷与 legacy 通道的 probe 现返回完整 `info` 表：能力协商之外，
  内存马前置判定（`PHP_SAPI` / `user_ini_filename` / `DOCUMENT_ROOT`）在
  session / legacy 通道上此前也拿不到数据。
- 测试：`real_php_native_gzip_plain_round_trip`（NATIVE 明文层 gzip，开/关）、
  `gzip_plain_envelope_round_trips`（信封构造与还原）；
  `real_php_all_encoders_round_trip` 改为遍历注册表全部编码器并跑
  命令/目录/整文件读写/偏移分块；`real_php_session_variants_round_trip` 补上
  `xor_session`（原数组里没有它，判断分支是死代码）；新增
  `real_php_db_round_trip_on_all_channels`（三条通道 × redis mock）、
  `session_handler_is_valid_php`（`php -l`）、
  `legacy_stubs_do_not_clobber_symbol_slot_zero`（回归守卫）。

### 修复（阻断级）

- **分块上传/下载对全部可选编码器均不可用**：`read_chunk`/`write_chunk` 缺少
  NATIVE/分阶段通道分支，走 legacy `k/x` 帧被 stub 以 404 拒绝；现已改走内置功能
  分发并支持 `o`/`l` 偏移与长度，配合 `ChunkedTransfer` 能力协商与下载护栏
  （返回块大于请求长度立即中止，避免旧 stub 造成无限追加写满磁盘）
- **进程级 panic 修复**：插件参数摘要 `&s[..64]` 与上传分块 `&content_b64[a..b]`
  按字节切 UTF-8 会 panic，而 release 构建 `panic = "abort"` 会终止整个进程并
  丢失全部会话；现改为按字符截断 / 显式报错
- **JSP stub 无法编译**：`DSW_mkdir` 缺少闭合花括号（后续方法被声明进方法体），
  且 md5 派发常量（最大 4294967295）被写成 Java int 字面量；现补花括号并加 `L` 后缀
- **JSP/ASPX 鉴权头名不匹配**：stub 查 CGI 形式 `HTTP_X_DEBUG_KEY`，客户端发
  `X-Debug-Key`，导致每个请求 404；JSP 改用 servlet 报文头原名，ASPX 兼容两种键名
- **ASP stub 运行期错误**：`Option Explicit` 下 `DoExec` 使用未声明的 `fso`；
  `StrToBytes("")` 触发 `ReDim arr(-1)` 使空输出命令整体失败；相对 `cd` 的分隔符
  字面量为空串导致拼出 `C:\wwwsub`
- **NATIVE 编码器的 session 模式错配**：`session: true` 会让客户端用分阶段通道
  向只认 `formData` 的 NATIVE stub 发裸密文请求体（恒定失败），现对 `native*` 忽略该开关
- **缺失命令 `test_proxy_upstream`**：前端调用、后端从未实现，设置页「测试代理连通性」
  100% 失败；现已实现（可配置探测地址，返回出口 IP 与耗时，写审计）
- 其他：`form_escape` 未转义 `%`（密码含 `%41` 时服务端解出不同字节 → 鉴权恒失败）；
  `chmod` 权限码来自远端 `perms` 且未校验（可注入命令）；交互式 PTY 把**目标自身**的
  127.0.0.1 当回调地址（远程目标必然超时）

### 安全

- **NATIVE 落地 stub 去除高危明文特征**：命令执行降级链不再出现候选函数数组，
  `__CMD__` 改为按 crc32b 符号表索引（0/20/21/22/23）探测与分发；
  `@exec(`/`@popen(`/`@passthru(`、`@eval($c)`、明文 `base64_*`、
  `@stat(`/`@touch(`/`@chdir(`、`is_dir(`、`stream_get_contents(`、`@pclose(`、
  `gzdecode`/`gzencode` 全部改为符号表调用；内部辅助函数改为中性命名
  （apply/index/load/save/clear/relocate/ensure/state/dsn/query/rule/bulk/dispatch）。
  符号表索引 20-30 为新增槽位，旧 stub 不受影响。
  回归：`native_stub_has_no_plain_sensitive_functions`（7 个变体逐一断言）+
  `real_php_exec_fallback_when_shell_exec_disabled`（禁用 shell_exec 后仍能降级执行）。
- 授权门补齐：`run_feature_plugin` 走 `session_ctx`（补到期与真实网络开关复查）、
  `pty_write/read/close` 校验归属会话存活、`get_session_probe` 补到期检查、
  自动重连前重跑授权检查、**关闭真实网络时强制断开全部会话并清理 PTY**
- `http_send` 与「测试连接」增加 Workspace **联合授权范围**校验（此前只检查全局开关，
  可打 127.0.0.1 / 169.254.169.254 等任意主机），越界需显式勾选覆盖并记 `override` 审计
- 本地路径策略改为跨平台实现：拒绝 UNC/设备路径与 ADS，按路径组件拒绝系统目录，
  默认仅允许用户主目录与临时目录（此前仅拒 POSIX 前缀，Windows 上等于没有校验），
  并给本地文件读取加大小上限
- 新增设置项 `tls_verify`（默认关闭，保持既有行为）与 `allow_arbitrary_local_paths`
  （默认 false）；`update_settings` 增加范围钳位与代理地址校验（原为静默直连）
- 响应读取统一流式限长（`session_post`、`run_code` 降级通道、`http_send`），
  避免恶意目标用超大响应撑爆内存（OOM abort）
- `run_code` 降级通道的临时脚本在**所有**返回路径上删除（原读取失败会残留可执行载荷）
- 请求日志脱敏覆盖密码的表单/引号转义形态与派生令牌，并改为「先脱敏后截断」；
  审计中的 URL 去掉 query（可能含密码）；移除遗留的调试 `eprintln!`
- 流密码变体（ChaCha20/Rabbit）响应改用**全新随机 IV/nonce**：
  原实现复用请求 IV，响应与请求密钥流重叠（两段密文异或即两段明文异或）
- 分阶段处理器错误分支补 nonce 帧（原被误判为「响应中未找到协议帧」）

### 变更

- `update_shell` 支持更新协议参数（编码方式 / 密钥盐 / session 开关）：
  此前 `protocol_params` 只能在创建时写入，用户重新生成 stub 换了编码器后
  只能删掉重建 Shell。变更写审计。
- 前端新增 `src/shells/encoders.ts`：编码方式 → 通道能力（是否支持 session）的
  单一来源，生成器与登记表单共用，消除「生成器能勾 session、登记表单没这个字段」。
- 前端质量门禁：新增 ESLint（含 `react-hooks` 规则）与 `pnpm check:ipc`
  （前端 `invoke` 名 ↔ 后端 `generate_handler!` 双向核对），均接入 CI
- CI：`cargo test` 增加 `DOSWORD_REQUIRE_PHP=1`，缺 php 时失败而非静默跳过（消除假绿）
- 出门修复：主内容区恢复滚动（此前 6 个视图超屏内容被裁且翻页按钮不可达）、
  分页随筛选收敛、全局快捷键不再抢输入框/终端按键、关闭标签页时断开会话、
  交互式终端轮询加 in-flight 互斥与失败提示、备份目录不再逐字符触发全量备份、
  Shell 详情页不再重复拉取 dashboard/listProtocols、`ShellProfile` DTO 补全生成

### 文档

- README：编码方式清单更新为 16 个（原写"XOR_BASE64 或 BASE64"）、补三条通道能力对齐
  与能力协商说明、PHP 依赖按编码器分档（5.3+ / 64 位 / PHP 7.1+ 与 openssl-gcm）、
  登记 Shell 一节补「编码方式/盐/session 可编辑」、订正「JSP/ASPX/ASP 客户端协议规划中」
  （客户端协议已实现，缺的是真实容器验证）。
- `docs/优化拓展方案.md`：新增「2026-10-19 本轮已修复」一节（含 8 项实际缺陷），
  并订正此前高估/过期的条目（编码器注册、请求调试、批量 API 接线、Rabbit 差分测试）。
- `docs/现代化方案.md`：W1/W3/W5 标记为已完成，W2/W4/W6 仍待做。
- README 订正与实现不符的声明：NATIVE stub 实际含明文 `@eval($c)` 与命令函数数组，
  XOR 密钥直接内嵌（不构成抗提取混淆），AES 为 256 位；分块传输需重新生成 stub；
  JSP/ASPX/ASP 当前不可端到端使用（**勿用于真实评估**）
- SECURITY.md 增补：stub 泄露＝密钥泄露、TLS 可选开启、本地路径策略、
  插件信任边界、审计含操作原文

## [0.1.0] - 2026-08-14

首个可用版本：授权范围内的 WebShell 生命周期管理客户端（Tauri 2 + React 19 + SQLite）。

### 新增

**授权与工作区**

- Workspace 登记与授权范围管理（精确主机 / `*.suffix` / CIDR / 裸通配）
- 授权到期检查与状态徽章、按 Workspace 筛选、批量探测
- 三层安全防线：真实网络协议默认关闭（需二次确认开启）、创建 Shell 需勾选授权确认、
  后端每次操作复查授权范围与到期时间

**协议与编码器**

- 标准 PHP WebShell 协议（类蚁剑）：探测 / 命令执行 / 文件浏览读写上传下载删除重命名建目录
- `NATIVE` 内置功能分发系列：功能函数内置于 stub 且经 md5 哈希分发，
  敏感函数经 crc32b 符号表查表调用，stub 无明文敏感函数与 `eval`
- 载荷加密变体：`native`（XOR）、`native_aes_ecb` / `native_aes_cbc`（AES-256）、`native_des`
- 自实现现代流密码变体：`native_chacha20`（RFC 8439）、`native_rabbit`（RFC 4503），
  在 Rust SDK 与 PHP stub 内各自纯实现并以 RFC 官方向量互验
- 业务伪装 OPSEC：stub 形如正常业务文件，功能隐藏在业务化命名的函数中
- JSP（`builtin.jsp.v1`）、ASP.NET（`builtin.aspnet.v1`）、经典 ASP（`builtin.asp.v1`）协议
- Python / Node stub 生成；MSSQL / Oracle / Redis 数据库驱动

**插件体系**

- 协议插件化：`crates/dosword-sdk` 为纯接口库（零 tauri 依赖），三步接入新协议
- 脚本型 `.plugin` 动态加载（JSON 清单 + 命令型/代码型执行定义）
- 二进制 `.plugin` 动态加载（Rust cdylib + `dlopen`，含 ABI 魔数与版本校验）
- 12 个内置功能插件：进程详情、端口扫描、ZIP 压缩、WebShell 扫描、Socks/HTTP 代理、
  文件搜索、网络信息、用户枚举、PHP 环境检测、代码执行、ByPassOpenBasedir、Bypass 向量库
- Bypass 向量库：9 个独立向量（禁用命令函数场景的降级链与 eval 通道）
- 虚拟终端（反弹 Shell）与交互式终端（linpty，支持 `su` / `vim` / `top`）

**界面**

- 命令终端（xterm.js，多 Tab、cwd 跟踪、历史持久化、GBK 编码、输出格式切换）
- 文件管理器（权限列、右键菜单、GBK/HEX 编辑、拖拽上传、分块传输与进度条）
- 数据库管理（PDO / 三驱动，连接探测、库表浏览、SQL 执行、结果网格、分页）
- 请求调试：协议帧环缓冲记录与检查（200 条，密码自动脱敏）
- 审计日志：连接 / 命令 / 文件 / 设置全量记录，分页查询与 CSV 导出
- 明亮 / 暗色主题系统

### 安全

- 安全加固 S1–S16：默认关闭任意代码执行、`run_code` eval 主通道收敛、密码转义、
  路径约束、授权门、PTY 级联、审计、流式限长、注入修复、加盐密钥派生

### 性能

- P1–P16：JSP 系列分块传输、插件锁外执行、批量操作并行、会话上下文与缓存优化
- 命令层异步化（阻塞线程池），网络操作不冻结 UI、多会话互不阻塞
- gzip 传输压缩（`native` 变体）

### 已知限制

- 导出的 Shell JSON 与备份文件仍含明文密码（可移植性优先；数据库内的连接密码与
  MCP 令牌已加密）
- 主密钥的威慑边界：系统钥匙串不可用时回落到数据目录内的 `master.key`（Unix 0600），
  同机同用户可读 —— 防的是数据库 / 备份外泄，不防本机提权读取
- Shell 列表单次最多 500 条（`query_shells` 上限）；批量探测同样以 500 为上限并在
  超过时于提示中说明
- 前端测试覆盖有限：vitest 已接入，当前覆盖编码器/协议参数、主题、共享组件；
  各视图与 `FileManager` / `Terminal` 等大组件仍无测试

[未发布]: https://github.com/lin9527ya/DoSword/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/lin9527ya/DoSword/releases/tag/v0.1.0
