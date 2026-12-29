# 14 · P4 信道拟态与纯 Rust 指纹可行性（Spike 报告）

> 对应 `docs/13` P4 与 `docs/3` 信道拟态引擎。
> 结论先行：**确定性部分（画像编译、节拍/路由/分片、传输抽象）已落地；浏览器级
> TLS/HTTP2/HTTP3 指纹对照尚未达标**，原因是当前 `reqwest + rustls` 栈没有控制
> ClientHello 扩展序/ GREASE 与 HTTP/2 SETTINGS 帧序的能力，而具备该能力的
> `wreq` / `boring` 需要 `cmake` + `ninja`（本环境缺失），无法在本轮编译验证。
> 按 `docs/13` §1.1：**暂不触发 Go 复评**（库能力存在，缺的是构建链），下一轮
> 补建构建链后做指纹对照测试再决策。

## 1. 本轮落地内容

| 组件 | 位置 | 说明 |
| --- | --- | --- |
| 传输抽象 | `src-tauri/src/protocol/transport.rs` | `HttpTransport` / `TransportRequest` / `TransportResponse`、`ReqwestTransport`、`send` / `send_with`；内存马 HTTP 通道已改走该 trait |
| HAR 编译 | `src-tauri/src/mimicry/har.rs` | 解析 HAR → `TrafficProfile`：路由（ID 段折叠 `{id}`）、Header 名顺序、安全 Header 常见值、Content-Type、请求/响应体积分布、耗时分布；Cookie/Authorization 值永不入库 |
| OpenAPI 编译 | `src-tauri/src/mimicry/openapi.rs` | 解析 OpenAPI 3 / Swagger 2（JSON + YAML）→ 路由白名单与 Content-Type |
| 节拍与分片 | `src-tauri/src/mimicry/shape.rs` | 确定性 xorshift64* 抖动（uniform / poisson，界内可复现）、加权路由轮转、按画像 p95 自适应分片（512 B–64 KiB） |
| 指纹基线 | `src-tauri/src/mimicry/fingerprint.rs` | Chrome HTTP/2 SETTINGS、伪头部顺序、Header 顺序与 TLS 基线规格；当前栈能力报告（如实标注 `parity_verified=false`） |
| 存储 | `storage.rs` 迁移 v12 | `traffic_profiles` 表（按 Shell 存画像 JSON + 哈希） |
| 命令 | `commands.rs` | `mimicry_import_har`、`mimicry_import_openapi`、`mimicry_get`、`mimicry_list`、`mimicry_remove`、`mimicry_plan`、`mimicry_fingerprint_status` |

## 2. 纯 Rust 指纹候选评估（Spike）

评估手段：`cargo search` / `cargo info` 核对 crates.io 元数据；检查本机
`cmake` / `ninja` / `clang` / `gcc` / `perl`。**未做编译验证**（见环境限制）。

| 候选 | 版本/状态 | 能力 | 构建要求 | 结论 |
| --- | --- | --- | --- | --- |
| `wreq` | `6.0.0-rc.31`（crates.io 可获取） | 文档声明 TLS/HTTP2 指纹（ja3/ja4 标签）；底层 `btls`（BoringSSL） | `cmake` + `ninja` + C/C++ 工具链 | 候选主线；本机缺 `cmake`/`ninja`，未编译 |
| `impit` | crates.io 为 `0.1.0` 占位包（"Parking space"） | 无可用实现 | — | 不可用 |
| `boring` + `h2` + `quinn` | crates 可用 | 手工控制 ClientHello / H2 帧序；`quinn` 提供 HTTP/3 | `cmake` + `ninja` | 备选（工作量大，但可控性最高） |
| `reqwest + rustls`（当前） | 已在用 | 普通 HTTPS / 代理 / 超时 | 无 | **不满足** Chrome JA3/JA4 / H2 帧序验收 |

环境检查（本机）：`cmake` 未找到、`ninja` 未找到；`clang` / `gcc` / `perl` 存在。
crates.io 可访问（`cargo info wreq` 已下载 crate 元数据）。

## 3. 验收对照

| 验收项 | 状态 | 说明 |
| --- | --- | --- |
| 与 Chrome 基线：JA3/JA4 一致 | **未达标** | 当前栈无法控制 ClientHello；尚无已编译的指纹栈。基线规格已在 `mimicry/fingerprint.rs` 固化 |
| HTTP/2 初始 SETTINGS 与伪头部顺序一致 | **未达标** | 基线（`HEADER_TABLE_SIZE=65536`、`ENABLE_PUSH=0`、`INITIAL_WINDOW_SIZE=6291456`、`MAX_HEADER_LIST_SIZE=262144`；伪头 `:method,:authority,:scheme,:path`）已固化；当前栈不可控 |
| HTTP/3 可用 | **未达标** | 当前无 QUIC 依赖 |
| 往返模糊测试（空/边界/随机/分片） | **部分达标** | 分片计划已做 300 轮随机总长/块长的覆盖性与连续性测试（零丢包/截断）；**协议整包**的加解密往返沿用既有测试，拟态报文整包 fuzz 尚未接入 |
| 拟态报文通过 JSON Schema 校验、熵与包长分布阈值 | **未实现** | 需要 payload 合成与预检模块（docs/3 L6），留待 P4 第二阶段 |
| 不达标时触发 Go 复评（§1.1） | **未触发** | 原因是本机缺构建工具导致候选栈无法验证，不是已确认的库能力缺失；先补构建链 |

## 4. 下一步（P4 第二阶段）

1. 补 `cmake` + `ninja`（CI 与开发机），新增可选 feature（如 `fingerprint-wreq`）做
   `wreq` 的编译与三平台产物验证，避免默认构建被 BoringSSL 工具链拖累。
2. 写本地 TLS ClientHello 抓包 / JA3-JA4 对照测试：Chrome 基线 vs 指纹栈，
   再加 HTTP/2 SETTINGS / 伪头部顺序的帧级断言。
3. 通过后把 `HttpTransport` 的默认实现切换为指纹栈，并让
   `mimicry_plan` 的延迟/分片/路由计划接入协议发包路径。
4. 若团队拒绝维护 BoringSSL 构建链，再按 `docs/13` §1.1 评估「Rust 主控 + 极窄
   Go egress worker（uTLS）」——仍不是控制面重写。
