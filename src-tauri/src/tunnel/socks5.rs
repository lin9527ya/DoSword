//! P5 本地 SOCKS5 入口：把本地 TCP 连接映射为隧道逻辑流，经真实 WebShell 载体出网。
//!
//! 结构：
//! - 每条活跃隧道对应一个 [`Socks5TunnelServer`]（本地回环监听）；
//! - 一个共享的 `MuxEngine`（客户端角色）+ 一个持续运行的 `pull` 循环承载所有逻辑流；
//! - 本地 SOCKS5 `CONNECT host:port` → `open_stream_to(target)` → 等 PHP 端点回
//!   `OPEN_OK`（确认目标 TCP 已连通）→ 回 SOCKS5 成功应答 → 双向桥接字节；
//! - 本地 `→` 隧道方向的写受流控窗口约束（`SendOutcome::Blocked` 时暂存待发缓冲，
//!   收到 `WINDOW_UPDATE` 后继续）；隧道 `→` 本地方向按帧顺序投递，支持半关闭。
//!
//! 安全边界：仅允许绑定回环地址；目标先经 [`TargetGuard`] 做确定性拦截
//! （云元数据 / 链路本地 / 可选的 CIDR 白名单与黑名单）。
//!
//! 已知边界：受 PHP 同步 SAPI 限制，一条 `pull` 请求的窗口（≤30s）结束时 PHP 会关闭
//! 目标 socket，本服务会断开该窗口内的所有本地连接并重建 `pull` 循环供后续新连接使用
//! （跨窗口的流保持需要常驻端点 / Connection Rollover）。

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use super::frame::FrameType;
use super::mux::{MuxConfig, MuxEngine, MuxEvent, Role, SendOutcome};
use super::webshell::{MAX_PULL_WINDOW_MS, PhpCarrierClient};

pub const DEFAULT_SOCKS_BIND: &str = "127.0.0.1:1080";
const MIN_WINDOW_MS: u64 = 500;
const MAX_PENDING_UPSTREAM: usize = 1024 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const LOCAL_READ_POLL: Duration = Duration::from_millis(30);

#[derive(Debug, Clone)]
pub struct Socks5Options {
    /// 本地监听地址，必须是回环（默认 `127.0.0.1:1080`，端口 0 表示随机端口）。
    pub bind: String,
    /// 单条 `pull` 请求的窗口（毫秒，clamp 500–30000）。
    pub window_ms: u64,
    /// 可选 CIDR 白名单（非空时目标必须为匹配的 IP 字面量）。
    pub allowed_cidrs: Vec<String>,
    /// 可选 CIDR 黑名单。
    pub denied_cidrs: Vec<String>,
    /// 可选 SOCKS5 用户名密码认证（RFC 1929）；两者必须同时提供或同时省略。
    pub username: Option<String>,
    pub password: Option<String>,
    /// BIND 在目标侧监听的地址字面量（默认 127.0.0.1；远程回连可设 0.0.0.0 或目标网卡 IP）。
    pub bind_host: String,
    /// 认证失败限速：窗口内允许的最大失败次数（0 表示关闭自动锁定）。
    pub auth_max_failures: u32,
    /// 认证失败统计窗口（秒，最小 1）。
    pub auth_window_secs: u64,
    /// 触发阈值后的临时锁定时间（秒，最小 1）。
    pub auth_lockout_secs: u64,
    /// 按用户名维度限速：窗口内同一用户名允许的最大失败次数（0 关闭；默认 5）。
    pub auth_username_max_failures: u32,
    /// 认证失败渐进退避基数（毫秒，默认 100；0 关闭）：下一次认证延迟按
    /// `min(max, base * 2^(已有失败次数-1))` 递增，IP/用户名维度取较大值。
    pub auth_backoff_base_ms: u64,
    /// 认证失败渐进退避上限（毫秒，默认 5000；开启退避时不得小于基数）。
    pub auth_backoff_max_ms: u64,
    /// 全局限速阈值：窗口内所有来源认证失败总数达到阈值后全局锁定认证（0 关闭；默认 30）。
    pub auth_global_max_failures: u32,
    /// BIND 入站对端 IP 白名单 CIDR（非空时只允许匹配的对端）。
    pub bind_allowed_cidrs: Vec<String>,
    /// BIND 入站对端 IP 黑名单 CIDR。
    pub bind_denied_cidrs: Vec<String>,
    /// BIND 入站对端端口范围下限（含；`None` 不限制）。
    pub bind_port_min: Option<u16>,
    /// BIND 入站对端端口范围上限（含；`None` 不限制）。
    pub bind_port_max: Option<u16>,
    /// BIND 空闲超时（秒，默认 120；0 表示关闭）：涵盖等待入站对端与桥接期间无流量。
    pub bind_idle_timeout_secs: u64,
    /// BIND 入站并发候选队列上限（1–64，默认 8）。
    pub bind_max_pending_peers: u32,
    /// BIND 候选在目标侧队列中的最长等待时间（秒，默认 30；0 表示关闭清理）。
    pub bind_candidate_timeout_secs: u64,
    /// UDP ASSOCIATE 整体空闲超时（秒，默认 120；0 表示关闭）：无有效 UDP 收发时结束关联并回收全部目标流。
    pub udp_idle_timeout_secs: u64,
    /// 单个 UDP 目标伪流空闲超时（秒，默认 60；0 表示关闭）：到期回收该目标流。
    pub udp_target_idle_timeout_secs: u64,
    /// UDP ASSOCIATE 单一关联最多并发的目标伪流数（1–64，默认 32），超限按最久未活动目标回收。
    pub udp_max_targets: u32,
    /// 目标侧域名解析正向结果缓存 TTL（秒，默认 60；0 关闭）。
    pub dns_cache_ttl_secs: u64,
    /// 目标侧域名解析失败/空结果负缓存 TTL（秒，默认 10；0 关闭）。
    pub dns_negative_cache_ttl_secs: u64,
    /// 多 IP 选择策略：`any`（默认，按解析顺序）/ `ipv4` / `ipv6`（优先族无结果时回退）。
    pub dns_prefer: String,
    /// 多 IP 时是否按解析列表轮询（默认 false，始终选策略排序后的首个 IP）。
    pub dns_round_robin: bool,
    /// LB 实例失联（INSTANCE_LOST）时是否自动尝试载体重绑（默认 false：立即关闭入口）；
    /// 开启后清理全部本地逻辑流并调用 `rebind()`，新实例可用时无需重启入口即可恢复。
    pub auto_rebind: bool,
}

impl Default for Socks5Options {
    fn default() -> Self {
        Self {
            bind: DEFAULT_SOCKS_BIND.to_string(),
            window_ms: super::webshell::DEFAULT_PULL_WINDOW_MS,
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            username: None,
            password: None,
            bind_host: "127.0.0.1".to_string(),
            auth_max_failures: 5,
            auth_window_secs: 60,
            auth_lockout_secs: 60,
            auth_username_max_failures: 5,
            auth_backoff_base_ms: 100,
            auth_backoff_max_ms: 5000,
            auth_global_max_failures: 30,
            bind_allowed_cidrs: Vec::new(),
            bind_denied_cidrs: Vec::new(),
            bind_port_min: None,
            bind_port_max: None,
            bind_idle_timeout_secs: 120,
            bind_max_pending_peers: 8,
            bind_candidate_timeout_secs: 30,
            udp_idle_timeout_secs: 120,
            udp_target_idle_timeout_secs: 60,
            udp_max_targets: 32,
            dns_cache_ttl_secs: 60,
            dns_negative_cache_ttl_secs: 10,
            dns_prefer: "any".to_string(),
            dns_round_robin: false,
            auto_rebind: false,
        }
    }
}

fn parse_cidr_list(items: &[String], label: &str) -> Result<Vec<IpNet>, String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse::<IpNet>()
                .map_err(|error| format!("{label} CIDR 非法（{item}）：{error}"))
        })
        .collect()
}

/// BIND 入站对端策略：CIDR 白/黑名单 + TCP 对端源端口范围（闭区间）。
#[derive(Debug, Clone)]
struct BindPeerPolicy {
    allow: Vec<IpNet>,
    /// 是否启用白名单；启用但 `allow` 为空表示「无任何对端可通过」（交集为空）。
    allow_configured: bool,
    deny: Vec<IpNet>,
    port_min: u16,
    port_max: u16,
}

impl Default for BindPeerPolicy {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            allow_configured: false,
            deny: Vec::new(),
            port_min: 1,
            port_max: u16::MAX,
        }
    }
}

impl BindPeerPolicy {
    fn new(
        allowed_cidrs: &[String],
        denied_cidrs: &[String],
        port_min: Option<u16>,
        port_max: Option<u16>,
    ) -> Result<Self, String> {
        let allow = parse_cidr_list(allowed_cidrs, "BIND 对端白名单")?;
        let allow_configured = !allow.is_empty();
        let deny = parse_cidr_list(denied_cidrs, "BIND 对端黑名单")?;
        if port_min == Some(0) {
            return Err("bindPortMin 必须在 1-65535 之间".to_string());
        }
        if port_max == Some(0) {
            return Err("bindPortMax 必须在 1-65535 之间".to_string());
        }
        let min = port_min.unwrap_or(1);
        let max = port_max.unwrap_or(u16::MAX);
        if min > max {
            return Err(format!("bindPortMin（{min}）不能大于 bindPortMax（{max}）"));
        }
        Ok(Self {
            allow,
            allow_configured,
            deny,
            port_min: min,
            port_max: max,
        })
    }

    fn check(&self, peer: SocketAddr) -> Result<(), u8> {
        let ip = peer.ip();
        if self.allow_configured && !self.allow.iter().any(|network| network.contains(&ip)) {
            return Err(0x02);
        }
        if self.deny.iter().any(|network| network.contains(&ip)) {
            return Err(0x02);
        }
        if peer.port() < self.port_min || peer.port() > self.port_max {
            return Err(0x02);
        }
        Ok(())
    }
}

/// 单个 BIND 请求携带的策略覆盖扩展（ATYP=0xF0，长度前缀 JSON）。
/// 语义为**只收紧不放宽**服务器级策略：CIDR 白名单取交集、黑名单取并集、
/// 端口范围取交集、空闲超时取更短值；`bindHost` 不能把回环监听放宽为非回环地址。
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindPolicyOverride {
    #[serde(default)]
    expect_host: Option<String>,
    #[serde(default)]
    expect_port: Option<u16>,
    #[serde(default)]
    bind_host: Option<String>,
    #[serde(default)]
    allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    denied_cidrs: Option<Vec<String>>,
    #[serde(default)]
    port_min: Option<u16>,
    #[serde(default)]
    port_max: Option<u16>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    max_pending_peers: Option<u32>,
    #[serde(default)]
    candidate_timeout_secs: Option<u64>,
}

struct EffectiveBindPolicy {
    bind_host: String,
    peer_policy: BindPeerPolicy,
    idle_timeout: Option<Duration>,
    max_pending_peers: u32,
    candidate_timeout: Option<Duration>,
}

fn intersect_cidrs(server: &[IpNet], request: &[IpNet]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for left in server {
        for right in request {
            if left.addr().is_ipv4() != right.addr().is_ipv4() {
                continue;
            }
            if left.contains(&right.network()) && left.prefix_len() <= right.prefix_len() {
                out.push(*right);
            } else if right.contains(&left.network()) && right.prefix_len() <= left.prefix_len() {
                out.push(*left);
            }
        }
    }
    out
}

/// 将服务器级 BIND 策略与请求级覆盖合并（只允许收紧，不允许放宽）。
fn merge_bind_policy(
    server_policy: &BindPeerPolicy,
    server_idle_timeout: Option<Duration>,
    server_bind_host: &str,
    server_max_pending: u32,
    server_candidate_timeout: Option<Duration>,
    over: Option<&BindPolicyOverride>,
) -> Result<EffectiveBindPolicy, String> {
    let Some(over) = over else {
        return Ok(EffectiveBindPolicy {
            bind_host: server_bind_host.to_string(),
            peer_policy: server_policy.clone(),
            idle_timeout: server_idle_timeout,
            max_pending_peers: server_max_pending,
            candidate_timeout: server_candidate_timeout,
        });
    };

    let bind_host = match over.bind_host.as_deref() {
        None => server_bind_host.to_string(),
        Some(raw) => {
            let requested = raw
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("BIND 请求 bindHost 非法：{raw}"))?;
            if let Ok(server_ip) = server_bind_host.parse::<IpAddr>()
                && server_ip.is_loopback()
                && !requested.is_loopback()
            {
                return Err("BIND 请求 bindHost 不能将回环监听放宽为非回环地址".to_string());
            }
            requested.to_string()
        }
    };

    let (allow, allow_configured) = match over.allowed_cidrs.as_deref() {
        None => (server_policy.allow.clone(), server_policy.allow_configured),
        Some(list) => {
            let requested = parse_cidr_list(list, "BIND 请求白名单")?;
            if requested.is_empty() {
                // 空数组不追加限制，也不能清除服务器白名单
                (server_policy.allow.clone(), server_policy.allow_configured)
            } else if server_policy.allow_configured {
                // 非空交集；交集为空时允许列表启用但为空 → 拒绝所有对端
                (intersect_cidrs(&server_policy.allow, &requested), true)
            } else {
                (requested, true)
            }
        }
    };

    let deny = match over.denied_cidrs.as_deref() {
        None => server_policy.deny.clone(),
        Some(list) => {
            let requested = parse_cidr_list(list, "BIND 请求黑名单")?;
            let mut merged = server_policy.deny.clone();
            for network in requested {
                if !merged.contains(&network) {
                    merged.push(network);
                }
            }
            merged
        }
    };

    if over.port_min == Some(0) || over.port_max == Some(0) {
        return Err("BIND 请求端口范围必须在 1-65535 之间".to_string());
    }
    let port_min = server_policy.port_min.max(over.port_min.unwrap_or(1));
    let port_max = server_policy
        .port_max
        .min(over.port_max.unwrap_or(u16::MAX));
    if port_min > port_max {
        return Err(format!(
            "BIND 请求端口范围与服务器策略无交集（{port_min}-{port_max}）"
        ));
    }

    let idle_timeout = match (server_idle_timeout, over.idle_timeout_secs) {
        (server, None) => server,
        (Some(server), Some(0)) => Some(server),
        (Some(server), Some(requested)) => {
            Some(std::cmp::min(server, Duration::from_secs(requested)))
        }
        (None, Some(0)) => None,
        (None, Some(requested)) => Some(Duration::from_secs(requested)),
    };

    let max_pending_peers = match over.max_pending_peers {
        None => server_max_pending,
        Some(0) => return Err("BIND 请求 maxPendingPeers 必须在 1-64 之间".to_string()),
        Some(requested) => {
            if requested > 64 {
                return Err("BIND 请求 maxPendingPeers 必须在 1-64 之间".to_string());
            }
            std::cmp::min(server_max_pending, requested)
        }
    };

    let candidate_timeout = match (server_candidate_timeout, over.candidate_timeout_secs) {
        (server, None) => server,
        (Some(server), Some(0)) => Some(server),
        (Some(server), Some(requested)) => {
            Some(std::cmp::min(server, Duration::from_secs(requested)))
        }
        (None, Some(0)) => None,
        (None, Some(requested)) => Some(Duration::from_secs(requested)),
    };

    Ok(EffectiveBindPolicy {
        bind_host,
        peer_policy: BindPeerPolicy {
            allow,
            allow_configured,
            deny,
            port_min,
            port_max,
        },
        idle_timeout,
        max_pending_peers,
        candidate_timeout,
    })
}

/// 目标确定性拦截：云元数据 / 链路本地地址 + 可选 CIDR 白/黑名单。
#[derive(Debug, Clone, Default)]
pub struct TargetGuard {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
}

impl TargetGuard {
    pub fn new(allowed_cidrs: &[String], denied_cidrs: &[String]) -> Result<Self, String> {
        let parse_list = |items: &[String], label: &str| -> Result<Vec<IpNet>, String> {
            items
                .iter()
                .map(|item| item.trim())
                .filter(|item| !item.is_empty())
                .map(|item| {
                    item.parse::<IpNet>()
                        .map_err(|error| format!("{label} CIDR 非法（{item}）：{error}"))
                })
                .collect()
        };
        Ok(Self {
            allow: parse_list(allowed_cidrs, "白名单")?,
            deny: parse_list(denied_cidrs, "黑名单")?,
        })
    }

    pub fn check(&self, host: &str) -> Result<(), String> {
        if is_forbidden_target(host) {
            return Err("目标属于云元数据 / 链路本地地址，已拒绝".to_string());
        }
        if self.allow.is_empty() && self.deny.is_empty() {
            return Ok(());
        }
        let normalized = host.trim().trim_matches(['[', ']']);
        let Some(ip) = normalized.parse::<IpAddr>().ok() else {
            return Err("配置了 CIDR 白名单/黑名单时，目标必须使用 IP 字面量".to_string());
        };
        if !self.allow.is_empty() && !self.allow.iter().any(|network| network.contains(&ip)) {
            return Err("目标不在允许的 CIDR 白名单内".to_string());
        }
        if self.deny.iter().any(|network| network.contains(&ip)) {
            return Err("目标命中拒绝 CIDR 列表".to_string());
        }
        Ok(())
    }
}

/// 是否为策略上必须拦截的元数据 / 链路本地地址。
pub fn is_forbidden_target(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal" | "metadata" | "instance-data" | "metadata.tencentyun.com"
    ) {
        return true;
    }
    let Ok(ip) = normalized.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(ipv4) => ipv4.is_link_local() || ipv4.is_unspecified(),
        IpAddr::V6(ipv6) => {
            ipv6.is_unicast_link_local()
                || ipv6.is_unspecified()
                || ipv6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_loopback_bind(bind: &str) -> bool {
    let host = if let Some(rest) = bind.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        match bind.rsplit_once(':') {
            Some((host, _)) => host,
            None => return false,
        }
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn target_address(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 构造发往 PHP daemon 的 BIND 目标：`bind:<host>:<port>|<maxPendingPeers>|<candidateTimeoutMs>`。
fn bind_open_target(
    bind_host: &str,
    max_pending_peers: u32,
    candidate_timeout: Option<Duration>,
) -> String {
    let timeout_ms = candidate_timeout
        .map(|limit| u64::try_from(limit.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    format!(
        "bind:{}|{}|{}",
        target_address(bind_host, 0),
        max_pending_peers,
        timeout_ms
    )
}

fn send_socks_reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

enum PumpEvent {
    /// PHP 端点已回 OPEN_OK（目标 TCP 已连接）。
    Opened,
    Data(Vec<u8>),
    Fin,
    Reset,
    WindowUpdated,
    Closed,
}

struct RouteEntry {
    generation: u64,
    tx: mpsc::Sender<PumpEvent>,
}

struct PumpInner {
    client: PhpCarrierClient,
    engine: MuxEngine,
    routes: HashMap<u32, RouteEntry>,
    generation: u64,
    closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksAuditKind {
    AuthFailed,
    AuthLockout,
}

/// 限速/审计告警的维度：源 IP、用户名或全局阈值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksAuditScope {
    Ip,
    Username,
    Global,
}

/// 认证失败 / 锁定的审计告警事件（由命令层写入审计日志并推送前端提醒）。
#[derive(Debug, Clone)]
pub struct SocksAuditAlert {
    pub kind: SocksAuditKind,
    pub scope: SocksAuditScope,
    pub tunnel_id: String,
    pub source: String,
    pub username: Option<String>,
    pub attempts: u32,
    pub max_attempts: u32,
    pub lockout_secs: u64,
    pub message: String,
}

pub type SocksAuditSink = Arc<dyn Fn(SocksAuditAlert) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthAttemptOutcome {
    pub ip_attempts: u32,
    pub ip_max: u32,
    pub ip_locked: bool,
    pub username_attempts: u32,
    pub username_max: u32,
    pub username_locked: bool,
    pub global_attempts: u32,
    pub global_max: u32,
    pub global_locked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthUnlockCounts {
    pub ips: u32,
    pub usernames: u32,
    pub global: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthLockInfo {
    /// `"ip"` 或 `"username"`
    pub scope: &'static str,
    pub target: String,
    pub remaining_secs: u64,
}

struct AuthFailureState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Default)]
struct AuthLimiterState {
    ips: HashMap<IpAddr, AuthFailureState>,
    usernames: HashMap<String, AuthFailureState>,
    global_failures: VecDeque<Instant>,
    global_locked_until: Option<Instant>,
}

const MAX_USERNAME_STATES: usize = 2048;

/// 认证失败滑动窗口限速：同时按源 IP 与用户名两个维度计数并独立锁定。
struct AuthLimiter {
    ip_max_failures: u32,
    username_max_failures: u32,
    window: Duration,
    lockout: Duration,
    backoff_base_ms: u64,
    backoff_max_ms: u64,
    global_max_failures: u32,
    states: Mutex<AuthLimiterState>,
}

fn record_state_failure(
    state: &mut AuthFailureState,
    max_failures: u32,
    now: Instant,
    window: Duration,
    lockout: Duration,
) -> (u32, bool) {
    if max_failures == 0 {
        return (0, false);
    }
    if let Some(until) = state.locked_until {
        if until > now {
            return (state.failures.len() as u32, true);
        }
        state.locked_until = None;
    }
    state
        .failures
        .retain(|at| now.duration_since(*at) <= window);
    state.failures.push_back(now);
    let attempts = state.failures.len() as u32;
    if attempts >= max_failures {
        state.failures.clear();
        state.locked_until = Some(now + lockout);
        (attempts, true)
    } else {
        (attempts, false)
    }
}

fn record_global_failure(
    state: &mut AuthLimiterState,
    max_failures: u32,
    now: Instant,
    window: Duration,
    lockout: Duration,
) -> (u32, bool) {
    if max_failures == 0 {
        return (0, false);
    }
    if let Some(until) = state.global_locked_until {
        if until > now {
            return (state.global_failures.len() as u32, true);
        }
        state.global_locked_until = None;
    }
    state
        .global_failures
        .retain(|at| now.duration_since(*at) <= window);
    state.global_failures.push_back(now);
    let attempts = state.global_failures.len() as u32;
    if attempts >= max_failures {
        state.global_failures.clear();
        state.global_locked_until = Some(now + lockout);
        (attempts, true)
    } else {
        (attempts, false)
    }
}

fn state_is_active(state: &AuthFailureState, now: Instant, window: Duration) -> bool {
    state.locked_until.map(|until| until > now).unwrap_or(false)
        || state
            .failures
            .iter()
            .any(|at| now.duration_since(*at) <= window)
}

fn check_locked(state: &mut AuthFailureState, now: Instant, window: Duration) -> Option<Duration> {
    if let Some(until) = state.locked_until {
        if until > now {
            return Some(until - now);
        }
        state.locked_until = None;
    }
    state
        .failures
        .retain(|at| now.duration_since(*at) <= window);
    None
}

impl AuthLimiter {
    fn new(
        ip_max_failures: u32,
        username_max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
        backoff_base_ms: u64,
        backoff_max_ms: u64,
        global_max_failures: u32,
    ) -> Self {
        Self {
            ip_max_failures,
            username_max_failures,
            window: Duration::from_secs(window_secs.max(1)),
            lockout: Duration::from_secs(lockout_secs.max(1)),
            backoff_base_ms,
            backoff_max_ms: backoff_max_ms.max(backoff_base_ms),
            global_max_failures,
            states: Mutex::new(AuthLimiterState::default()),
        }
    }

    fn lockout_secs(&self) -> u64 {
        self.lockout.as_secs()
    }

    fn globally_locked(&self) -> Option<Duration> {
        let mut states = self.states.lock().ok()?;
        let now = Instant::now();
        if let Some(until) = states.global_locked_until {
            if until > now {
                return Some(until - now);
            }
            states.global_locked_until = None;
        }
        states
            .global_failures
            .retain(|at| now.duration_since(*at) <= self.window);
        None
    }

    fn backoff_for_attempts(&self, attempts: u32) -> Duration {
        if self.backoff_base_ms == 0 || attempts == 0 {
            return Duration::ZERO;
        }
        let exponent = attempts.saturating_sub(1).min(20);
        let delay_ms = self
            .backoff_base_ms
            .saturating_mul(1u64 << exponent)
            .min(self.backoff_max_ms);
        Duration::from_millis(delay_ms)
    }

    /// 计算本次认证应施加的渐进退避延迟（IP 与用户名维度取较大值）。
    fn backoff_delay(&self, ip: Option<IpAddr>, username: Option<&str>) -> Duration {
        if self.backoff_base_ms == 0 {
            return Duration::ZERO;
        }
        let Ok(states) = self.states.lock() else {
            return Duration::ZERO;
        };
        let now = Instant::now();
        let mut attempts = 0u32;
        if let Some(ip) = ip
            && let Some(state) = states.ips.get(&ip)
        {
            let count = state
                .failures
                .iter()
                .filter(|at| now.duration_since(**at) <= self.window)
                .count() as u32;
            attempts = attempts.max(count);
        }
        if let Some(name) = username.filter(|value| !value.is_empty())
            && let Some(state) = states.usernames.get(name)
        {
            let count = state
                .failures
                .iter()
                .filter(|at| now.duration_since(**at) <= self.window)
                .count() as u32;
            attempts = attempts.max(count);
        }
        self.backoff_for_attempts(attempts)
    }

    fn locked_for_ip(&self, ip: IpAddr) -> Option<Duration> {
        let mut states = self.states.lock().ok()?;
        let now = Instant::now();
        let mut remove = false;
        let result = if let Some(state) = states.ips.get_mut(&ip) {
            let locked = check_locked(state, now, self.window);
            if locked.is_none() && state.failures.is_empty() {
                remove = true;
            }
            locked
        } else {
            None
        };
        if remove {
            states.ips.remove(&ip);
        }
        result
    }

    fn locked_for_username(&self, username: &str) -> Option<Duration> {
        if username.is_empty() {
            return None;
        }
        let mut states = self.states.lock().ok()?;
        let now = Instant::now();
        let mut remove = false;
        let result = if let Some(state) = states.usernames.get_mut(username) {
            let locked = check_locked(state, now, self.window);
            if locked.is_none() && state.failures.is_empty() {
                remove = true;
            }
            locked
        } else {
            None
        };
        if remove {
            states.usernames.remove(username);
        }
        result
    }

    fn record_failure(&self, ip: IpAddr, username: Option<&str>) -> AuthAttemptOutcome {
        let mut states = match self.states.lock() {
            Ok(states) => states,
            Err(_) => {
                return AuthAttemptOutcome {
                    ip_attempts: 0,
                    ip_max: self.ip_max_failures,
                    ip_locked: false,
                    username_attempts: 0,
                    username_max: self.username_max_failures,
                    username_locked: false,
                    global_attempts: 0,
                    global_max: self.global_max_failures,
                    global_locked: false,
                };
            }
        };
        let now = Instant::now();
        let (ip_attempts, ip_locked) = if self.ip_max_failures > 0 {
            let state = states.ips.entry(ip).or_insert_with(|| AuthFailureState {
                failures: VecDeque::new(),
                locked_until: None,
            });
            record_state_failure(state, self.ip_max_failures, now, self.window, self.lockout)
        } else {
            (0, false)
        };
        let (username_attempts, username_locked) = match username.filter(|value| !value.is_empty())
        {
            Some(name) if self.username_max_failures > 0 => {
                states
                    .usernames
                    .retain(|_, state| state_is_active(state, now, self.window));
                let track = states.usernames.contains_key(name)
                    || states.usernames.len() < MAX_USERNAME_STATES;
                if track {
                    let state = states.usernames.entry(name.to_string()).or_insert_with(|| {
                        AuthFailureState {
                            failures: VecDeque::new(),
                            locked_until: None,
                        }
                    });
                    record_state_failure(
                        state,
                        self.username_max_failures,
                        now,
                        self.window,
                        self.lockout,
                    )
                } else {
                    (0, false)
                }
            }
            _ => (0, false),
        };
        let (global_attempts, global_locked) = record_global_failure(
            &mut states,
            self.global_max_failures,
            now,
            self.window,
            self.lockout,
        );
        AuthAttemptOutcome {
            ip_attempts,
            ip_max: self.ip_max_failures,
            ip_locked,
            username_attempts,
            username_max: self.username_max_failures,
            username_locked,
            global_attempts,
            global_max: self.global_max_failures,
            global_locked,
        }
    }

    fn record_success(&self, ip: IpAddr, username: Option<&str>) {
        if let Ok(mut states) = self.states.lock() {
            states.ips.remove(&ip);
            if let Some(name) = username.filter(|value| !value.is_empty()) {
                states.usernames.remove(name);
            }
        }
    }

    /// 手工解锁：`ip`/`username` 为 `None` 表示该维度全部解锁；两者都为 `None` 则清空全部。
    fn unlock(&self, ip: Option<IpAddr>, username: Option<&str>) -> AuthUnlockCounts {
        let mut states = match self.states.lock() {
            Ok(states) => states,
            Err(_) => {
                return AuthUnlockCounts {
                    ips: 0,
                    usernames: 0,
                    global: false,
                };
            }
        };
        if ip.is_none() && username.map(str::is_empty).unwrap_or(true) {
            let ips = states.ips.len() as u32;
            let usernames = states.usernames.len() as u32;
            let global =
                states.global_locked_until.take().is_some() || !states.global_failures.is_empty();
            states.global_failures.clear();
            states.ips.clear();
            states.usernames.clear();
            return AuthUnlockCounts {
                ips,
                usernames,
                global,
            };
        }
        let mut ips = 0;
        let mut usernames = 0;
        if let Some(ip) = ip
            && states.ips.remove(&ip).is_some()
        {
            ips = 1;
        }
        if let Some(name) = username.filter(|value| !value.is_empty())
            && states.usernames.remove(name).is_some()
        {
            usernames = 1;
        }
        AuthUnlockCounts {
            ips,
            usernames,
            global: false,
        }
    }

    fn locked_summary(&self) -> Vec<AuthLockInfo> {
        let Ok(mut states) = self.states.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut out = Vec::new();
        if let Some(until) = states.global_locked_until {
            if until > now {
                out.push(AuthLockInfo {
                    scope: "global",
                    target: "*".to_string(),
                    remaining_secs: ((until - now).as_millis().saturating_add(999) / 1000).max(1)
                        as u64,
                });
            } else {
                states.global_locked_until = None;
            }
        }
        states
            .global_failures
            .retain(|at| now.duration_since(*at) <= self.window);
        states
            .ips
            .retain(|_, state| state_is_active(state, now, self.window));
        for (ip, state) in &states.ips {
            if let Some(until) = state.locked_until
                && until > now
            {
                out.push(AuthLockInfo {
                    scope: "ip",
                    target: ip.to_string(),
                    remaining_secs: ((until - now).as_millis().saturating_add(999) / 1000).max(1)
                        as u64,
                });
            }
        }
        states
            .usernames
            .retain(|_, state| state_is_active(state, now, self.window));
        for (name, state) in &states.usernames {
            if let Some(until) = state.locked_until
                && until > now
            {
                out.push(AuthLockInfo {
                    scope: "username",
                    target: name.clone(),
                    remaining_secs: ((until - now).as_millis().saturating_add(999) / 1000).max(1)
                        as u64,
                });
            }
        }
        out.sort_by(|left, right| {
            (left.scope, left.target.as_str()).cmp(&(right.scope, right.target.as_str()))
        });
        out
    }
}
struct ConnectionContext {
    inner: Arc<Mutex<PumpInner>>,
    stop: Arc<AtomicBool>,
    guard: TargetGuard,
    credentials: Option<(String, String)>,
    /// 常驻 PHP daemon 可用时才开启 UDP ASSOCIATE / BIND（伪流由 daemon 实现）。
    daemon_enabled: bool,
    /// BIND 在目标侧监听的地址字面量。
    bind_host: String,
    bind_peer_policy: BindPeerPolicy,
    /// BIND 空闲超时；`None` 表示不启用（配置为 0）。
    bind_idle_timeout: Option<Duration>,
    /// BIND 入站并发候选队列上限（1–64）。
    bind_max_pending_peers: u32,
    /// BIND 候选超时清理；`None` 表示关闭。
    bind_candidate_timeout: Option<Duration>,
    /// UDP ASSOCIATE 整体空闲超时；`None` 表示关闭。
    udp_idle_timeout: Option<Duration>,
    /// 单个 UDP 目标伪流空闲超时；`None` 表示关闭。
    udp_target_idle_timeout: Option<Duration>,
    /// UDP ASSOCIATE 单关联最大目标伪流数（1–64）。
    udp_max_targets: u32,
    /// 目标侧域名解析缓存与多 IP 选择策略。
    dns: DnsResolver,
    tunnel_id: String,
    auth_limiter: Arc<AuthLimiter>,
    audit: Option<SocksAuditSink>,
}

/// 本地 SOCKS5 监听器（每条隧道一个）。`Drop` 时停止监听并通知载体退出。
pub struct Socks5TunnelServer {
    tunnel_id: String,
    local_addr: String,
    port: u16,
    stop: Arc<AtomicBool>,
    client: PhpCarrierClient,
    auth_limiter: Arc<AuthLimiter>,
}

impl Socks5TunnelServer {
    pub fn start(
        tunnel_id: String,
        client: PhpCarrierClient,
        options: Socks5Options,
    ) -> Result<Self, String> {
        Self::start_with_audit(tunnel_id, client, options, None)
    }

    pub fn start_with_audit(
        tunnel_id: String,
        client: PhpCarrierClient,
        options: Socks5Options,
        audit: Option<SocksAuditSink>,
    ) -> Result<Self, String> {
        let bind = if options.bind.trim().is_empty() {
            DEFAULT_SOCKS_BIND
        } else {
            options.bind.trim()
        };
        if !is_loopback_bind(bind) {
            return Err(
                "本地 SOCKS5 仅允许绑定回环地址（127.0.0.1 / ::1 / localhost）".to_string(),
            );
        }
        let guard = TargetGuard::new(&options.allowed_cidrs, &options.denied_cidrs)?;
        let credentials = match (options.username.as_deref(), options.password.as_deref()) {
            (None, None) => None,
            (Some(username), Some(password)) => {
                if username.is_empty()
                    || password.is_empty()
                    || username.len() > 255
                    || password.len() > 255
                {
                    return Err("SOCKS5 用户名/密码不能为空且各自不得超过 255 字节".to_string());
                }
                Some((username.to_string(), password.to_string()))
            }
            _ => {
                return Err("SOCKS5 认证需同时提供 username 与 password".to_string());
            }
        };
        if options.auth_backoff_base_ms > 0
            && options.auth_backoff_max_ms < options.auth_backoff_base_ms
        {
            return Err("authBackoffMaxMs 不能小于 authBackoffBaseMs".to_string());
        }
        let bind_host = if options.bind_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            options.bind_host.trim().to_string()
        };
        let bind_host = bind_host
            .parse::<IpAddr>()
            .map_err(|_| "bindHost 必须是 IP 字面量（如 127.0.0.1 / 0.0.0.0 / ::）".to_string())?
            .to_string();
        if options.udp_max_targets == 0 || options.udp_max_targets > 64 {
            return Err("udpMaxTargets 必须在 1-64 之间".to_string());
        }
        let dns_prefer = DnsPrefer::parse(&options.dns_prefer)?;
        // 优先确保常驻 PHP 端点在线（跨 pull 窗口保持目标 socket）；失败则回落旧版。
        let _ = client.ensure_persistent();
        let daemon_enabled = client.is_persistent();
        // 启动前先确认载体端点可达且鉴权有效，避免把本地监听器挂到死隧道上。
        client
            .ping()
            .map_err(|error| format!("隧道载体不可用：{error}"))?;
        let window_ms = options.window_ms.clamp(MIN_WINDOW_MS, MAX_PULL_WINDOW_MS);
        let listener = TcpListener::bind(bind)
            .map_err(|error| format!("本地 SOCKS5 监听 {bind} 失败：{error}"))?;
        let actual = listener.local_addr().map_err(|error| error.to_string())?;
        let port = actual.port();
        let local_addr = format!("socks5://{actual}");
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;

        let wire_id = client.wire_id();
        let inner = Arc::new(Mutex::new(PumpInner {
            client: client.clone(),
            engine: MuxEngine::new(wire_id, Role::Client, MuxConfig::default()),
            routes: HashMap::new(),
            generation: 0,
            closed: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let auto_rebind = options.auto_rebind;
        let pull_client = client.clone();
        let pull_inner = Arc::clone(&inner);
        let pull_stop = Arc::clone(&stop);
        thread::spawn(move || {
            pull_loop(
                pull_client,
                pull_inner,
                pull_stop,
                wire_id,
                window_ms,
                auto_rebind,
            )
        });

        let bind_peer_policy = BindPeerPolicy::new(
            &options.bind_allowed_cidrs,
            &options.bind_denied_cidrs,
            options.bind_port_min,
            options.bind_port_max,
        )?;
        let bind_idle_timeout = (options.bind_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(options.bind_idle_timeout_secs));
        if options.bind_max_pending_peers == 0 || options.bind_max_pending_peers > 64 {
            return Err("bindMaxPendingPeers 必须在 1-64 之间".to_string());
        }
        let bind_candidate_timeout = (options.bind_candidate_timeout_secs > 0)
            .then(|| Duration::from_secs(options.bind_candidate_timeout_secs));
        let udp_idle_timeout = (options.udp_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(options.udp_idle_timeout_secs));
        let udp_target_idle_timeout = (options.udp_target_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(options.udp_target_idle_timeout_secs));
        let dns = DnsResolver::new(
            client.clone(),
            (options.dns_cache_ttl_secs > 0)
                .then(|| Duration::from_secs(options.dns_cache_ttl_secs)),
            (options.dns_negative_cache_ttl_secs > 0)
                .then(|| Duration::from_secs(options.dns_negative_cache_ttl_secs)),
            dns_prefer,
            options.dns_round_robin,
        );
        let auth_limiter = Arc::new(AuthLimiter::new(
            options.auth_max_failures,
            options.auth_username_max_failures,
            options.auth_window_secs,
            options.auth_lockout_secs,
            options.auth_backoff_base_ms,
            options.auth_backoff_max_ms,
            options.auth_global_max_failures,
        ));
        let ctx = Arc::new(ConnectionContext {
            inner,
            stop: Arc::clone(&stop),
            guard,
            credentials,
            daemon_enabled,
            bind_host,
            bind_peer_policy,
            bind_idle_timeout,
            bind_max_pending_peers: options.bind_max_pending_peers,
            bind_candidate_timeout,
            udp_idle_timeout,
            udp_target_idle_timeout,
            udp_max_targets: options.udp_max_targets,
            dns,
            tunnel_id: tunnel_id.clone(),
            auth_limiter: Arc::clone(&auth_limiter),
            audit,
        });
        let accept_stop = Arc::clone(&stop);
        thread::spawn(move || accept_loop(listener, ctx, accept_stop));

        Ok(Self {
            tunnel_id,
            local_addr,
            port,
            stop,
            client,
            auth_limiter,
        })
    }

    pub fn tunnel_id(&self) -> &str {
        &self.tunnel_id
    }

    pub fn local_addr(&self) -> &str {
        &self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// 当前仍处于锁定状态的 IP / 用户名（剩余时长四舍五入到秒，最小 1）。
    pub fn auth_locks(&self) -> Vec<AuthLockInfo> {
        self.auth_limiter.locked_summary()
    }

    /// 手工解除认证失败锁定。`source_ip` / `username` 为 `None` 时清空该维度/全部状态。
    pub fn unlock_auth(
        &self,
        source_ip: Option<IpAddr>,
        username: Option<&str>,
    ) -> AuthUnlockCounts {
        self.auth_limiter.unlock(source_ip, username)
    }

    /// 停止本地监听并请求当前 `pull` 循环退出（幂等）。
    pub fn stop(&self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        self.client.stop_pull();
    }
}

impl Drop for Socks5TunnelServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// C2 透明 TCP 中继配置（固定目标，本地回环监听，经隧道逻辑流双向桥接）。
#[derive(Debug, Clone)]
pub struct TransparentRelayOptions {
    /// 本地回环监听地址（默认 `127.0.0.1:0` 随机端口）。
    pub bind: String,
    /// 固定目标 `host:port`（域名在启动时经目标侧解析并固定 IP）。
    pub target: String,
    /// 单条 pull 窗口（毫秒，clamp 500–30000）。
    pub window_ms: u64,
    /// 单条中继连接空闲超时（秒，默认 300；0 关闭）。
    pub idle_timeout_secs: u64,
    /// 可选目标 CIDR 白名单。
    pub allowed_cidrs: Vec<String>,
    /// 可选目标 CIDR 黑名单。
    pub denied_cidrs: Vec<String>,
    /// LB 实例失联时是否自动尝试载体重绑（默认 false）。
    pub auto_rebind: bool,
}

impl Default for TransparentRelayOptions {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:0".to_string(),
            target: String::new(),
            window_ms: super::webshell::DEFAULT_PULL_WINDOW_MS,
            idle_timeout_secs: 300,
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            auto_rebind: false,
        }
    }
}

/// 本地透明 TCP C2 中继（单一固定目标；与 SOCKS5 入口共享同一套 Mux pump 语义）。
pub struct TransparentTcpRelay {
    tunnel_id: String,
    target: String,
    local_addr: String,
    port: u16,
    stop: Arc<AtomicBool>,
    client: PhpCarrierClient,
}

impl TransparentTcpRelay {
    pub fn start(
        tunnel_id: String,
        client: PhpCarrierClient,
        options: TransparentRelayOptions,
    ) -> Result<Self, String> {
        let bind = if options.bind.trim().is_empty() {
            "127.0.0.1:0"
        } else {
            options.bind.trim()
        };
        if !is_loopback_bind(bind) {
            return Err("C2 透明中继仅允许绑定回环地址（127.0.0.1 / ::1 / localhost）".to_string());
        }
        let (host, port) = super::c2::parse_host_port(&options.target)?;
        let guard = TargetGuard::new(&options.allowed_cidrs, &options.denied_cidrs)?;
        let window_ms = options.window_ms.clamp(MIN_WINDOW_MS, MAX_PULL_WINDOW_MS);
        let idle_timeout =
            (options.idle_timeout_secs > 0).then(|| Duration::from_secs(options.idle_timeout_secs));

        let connect_host = if let Ok(ip) = host.parse::<IpAddr>() {
            guard
                .check(&ip.to_string())
                .map_err(|reason| format!("C2 中继目标被拦截：{reason}"))?;
            ip.to_string()
        } else {
            if is_forbidden_target(&host) {
                return Err("C2 中继目标被确定性策略拦截".to_string());
            }
            let ips = client
                .resolve_host(&host)
                .map_err(|error| format!("C2 中继目标域名解析失败：{error}"))?;
            check_resolved_ips(&guard, &host, &ips, DnsPrefer::Any, None)
                .map_err(|reason| format!("C2 中继目标策略复检失败：{reason}"))?
        };
        let target = target_address(&connect_host, port);

        let _ = client.ensure_persistent();
        client
            .ping()
            .map_err(|error| format!("隧道载体不可用：{error}"))?;
        let listener = TcpListener::bind(bind)
            .map_err(|error| format!("C2 中继本地监听 {bind} 失败：{error}"))?;
        let actual = listener.local_addr().map_err(|error| error.to_string())?;
        let local_port = actual.port();
        let local_addr = format!("c2relay://{actual}");
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;

        let wire_id = client.wire_id();
        let inner = Arc::new(Mutex::new(PumpInner {
            client: client.clone(),
            engine: MuxEngine::new(wire_id, Role::Client, MuxConfig::default()),
            routes: HashMap::new(),
            generation: 0,
            closed: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let dns = DnsResolver::new(client.clone(), None, None, DnsPrefer::Any, false);
        let auth_limiter = Arc::new(AuthLimiter::new(0, 0, 1, 1, 0, 0, 0));
        let bind_peer_policy = BindPeerPolicy::new(&[], &[], None, None)?;
        let ctx = Arc::new(ConnectionContext {
            inner: Arc::clone(&inner),
            stop: Arc::clone(&stop),
            guard,
            credentials: None,
            daemon_enabled: false,
            bind_host: "127.0.0.1".to_string(),
            bind_peer_policy,
            bind_idle_timeout: None,
            bind_max_pending_peers: 1,
            bind_candidate_timeout: None,
            udp_idle_timeout: None,
            udp_target_idle_timeout: None,
            udp_max_targets: 1,
            dns,
            tunnel_id: tunnel_id.clone(),
            auth_limiter,
            audit: None,
        });
        let auto_rebind = options.auto_rebind;
        let pull_client = client.clone();
        let pull_inner = Arc::clone(&inner);
        let pull_stop = Arc::clone(&stop);
        thread::spawn(move || {
            pull_loop(
                pull_client,
                pull_inner,
                pull_stop,
                wire_id,
                window_ms,
                auto_rebind,
            )
        });
        let accept_stop = Arc::clone(&stop);
        let accept_ctx = Arc::clone(&ctx);
        let accept_target = target.clone();
        thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let ctx = Arc::clone(&accept_ctx);
                        let target = accept_target.clone();
                        thread::spawn(move || {
                            handle_transparent_relay_client(stream, ctx, target, idle_timeout);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            tunnel_id,
            target,
            local_addr,
            port: local_port,
            stop,
            client,
        })
    }

    pub fn tunnel_id(&self) -> &str {
        &self.tunnel_id
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn local_addr(&self) -> &str {
        &self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        self.client.stop_pull();
    }
}

impl Drop for TransparentTcpRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_transparent_relay_client(
    client: TcpStream,
    ctx: Arc<ConnectionContext>,
    target: String,
    idle_timeout: Option<Duration>,
) {
    let (stream_id, generation, rx) = match open_pump_stream(&ctx.inner, &target) {
        Ok(value) => value,
        Err(_) => return,
    };
    let events = match wait_for_open(&rx, OPEN_TIMEOUT, &ctx.stop) {
        Ok(prelude) => prelude,
        Err(_) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            return;
        }
    };
    bridge_stream(
        client,
        &ctx,
        stream_id,
        generation,
        rx,
        events,
        BridgeOptions {
            from_tunnel: Vec::new(),
            to_tunnel: Vec::new(),
            idle_timeout,
        },
    );
}

fn accept_loop(listener: TcpListener, ctx: Arc<ConnectionContext>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let ctx = Arc::clone(&ctx);
                thread::spawn(move || handle_client(stream, ctx));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn pull_loop(
    client: PhpCarrierClient,
    inner: Arc<Mutex<PumpInner>>,
    stop: Arc<AtomicBool>,
    wire_id: [u8; 8],
    window_ms: u64,
    auto_rebind: bool,
) {
    let mut failures = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let callback_failed = Arc::new(AtomicBool::new(false));
        let cb_inner = Arc::clone(&inner);
        let cb_stop = Arc::clone(&stop);
        let cb_failed = Arc::clone(&callback_failed);
        let result = client.pull_stream(window_ms, |frame| {
            let mut guard = match cb_inner.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    cb_failed.store(true, Ordering::Relaxed);
                    return false;
                }
            };
            let frame_type = frame.frame_type;
            let stream_id = frame.stream_id;
            let events = match guard.engine.ingest(frame) {
                Ok(events) => events,
                Err(_) => {
                    cb_failed.store(true, Ordering::Relaxed);
                    return false;
                }
            };
            if frame_type == FrameType::OpenOk
                && let Some(entry) = guard.routes.get(&stream_id)
            {
                let _ = entry.tx.send(PumpEvent::Opened);
            }
            for event in events {
                match event {
                    MuxEvent::Data { stream_id, bytes } => {
                        if let Some(entry) = guard.routes.get(&stream_id) {
                            let _ = entry.tx.send(PumpEvent::Data(bytes));
                        }
                    }
                    MuxEvent::RemoteFin { stream_id } => {
                        if let Some(entry) = guard.routes.get(&stream_id) {
                            let _ = entry.tx.send(PumpEvent::Fin);
                        }
                    }
                    MuxEvent::Reset { stream_id } => {
                        if let Some(entry) = guard.routes.remove(&stream_id) {
                            let _ = entry.tx.send(PumpEvent::Reset);
                        }
                    }
                    MuxEvent::WindowUpdated { stream_id, .. } => {
                        if let Some(entry) = guard.routes.get(&stream_id) {
                            let _ = entry.tx.send(PumpEvent::WindowUpdated);
                        }
                    }
                    _ => {}
                }
            }
            let outbound = guard.engine.take_outbound();
            if !outbound.is_empty() && guard.client.push_frames(&outbound).is_err() {
                cb_failed.store(true, Ordering::Relaxed);
                return false;
            }
            !cb_stop.load(Ordering::Relaxed)
        });

        let callback_failed_flag = callback_failed.load(Ordering::Relaxed);
        let instance_lost = client.instance_lost().is_some()
            || result
                .as_ref()
                .err()
                .is_some_and(|error| crate::tunnel::lb::is_instance_lost_error(error));
        if instance_lost {
            // LB 实例切换 / 常驻状态丢失：先清理全部本地逻辑流（旧流无法跨实例恢复）。
            if let Ok(mut guard) = inner.lock() {
                guard.generation += 1;
                guard.engine = MuxEngine::new(wire_id, Role::Client, MuxConfig::default());
                let routes = std::mem::take(&mut guard.routes);
                for (_, entry) in routes {
                    let _ = entry.tx.send(PumpEvent::Closed);
                }
                guard.closed = true;
            }
            if !auto_rebind {
                stop.store(true, Ordering::SeqCst);
                break;
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match client.rebind() {
                Ok(_) => {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(mut guard) = inner.lock() {
                        guard.closed = false;
                        guard.engine = MuxEngine::new(wire_id, Role::Client, MuxConfig::default());
                    }
                    failures = 0;
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(_) => {
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }
        if client.is_persistent()
            && result.is_ok()
            && !callback_failed_flag
            && !stop.load(Ordering::Relaxed)
        {
            // 常驻端点模式下窗口结束不销毁流：保持 MuxEngine / 本地连接，
            // 用同一游标立刻重连下一轮 pull。
            failures = 0;
            thread::sleep(Duration::from_millis(5));
            continue;
        }

        let mut fatal = false;
        {
            let Ok(mut guard) = inner.lock() else {
                break;
            };
            guard.generation += 1;
            guard.engine = MuxEngine::new(wire_id, Role::Client, MuxConfig::default());
            let routes = std::mem::take(&mut guard.routes);
            for (_, entry) in routes {
                let _ = entry.tx.send(PumpEvent::Closed);
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if result.is_err() || callback_failed_flag || started.elapsed() < Duration::from_secs(1)
            {
                failures += 1;
                if failures >= 5 {
                    guard.closed = true;
                    fatal = true;
                }
            } else {
                failures = 0;
            }
        }
        if fatal {
            stop.store(true, Ordering::SeqCst);
            break;
        }
        let backoff = if failures > 0 {
            Duration::from_millis(250 * failures as u64)
        } else {
            Duration::from_millis(20)
        };
        let until = Instant::now() + backoff;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
    }
    if let Ok(mut guard) = inner.lock() {
        guard.closed = true;
        let routes = std::mem::take(&mut guard.routes);
        for (_, entry) in routes {
            let _ = entry.tx.send(PumpEvent::Closed);
        }
    }
}

fn open_pump_stream(
    inner: &Arc<Mutex<PumpInner>>,
    target: &str,
) -> Result<(u32, u64, mpsc::Receiver<PumpEvent>), String> {
    let mut guard = inner.lock().map_err(|_| "隧道泵锁异常".to_string())?;
    if guard.closed {
        return Err("隧道载体已停止".to_string());
    }
    let stream_id = guard
        .engine
        .open_stream_to(target)
        .map_err(|error| error.to_string())?;
    let generation = guard.generation;
    let (tx, rx) = mpsc::channel();
    guard
        .routes
        .insert(stream_id, RouteEntry { generation, tx });
    let outbound = guard.engine.take_outbound();
    if let Err(error) = guard.client.push_frames(&outbound) {
        guard.routes.remove(&stream_id);
        let _ = guard.engine.reset_stream(stream_id);
        let _ = guard.engine.take_outbound();
        return Err(error);
    }
    Ok((stream_id, generation, rx))
}

fn pump_send(
    inner: &Arc<Mutex<PumpInner>>,
    stream_id: u32,
    generation: u64,
    data: &[u8],
) -> Result<usize, String> {
    let mut guard = inner.lock().map_err(|_| "隧道泵锁异常".to_string())?;
    if guard.closed {
        return Err("隧道载体已停止".to_string());
    }
    let ours = guard
        .routes
        .get(&stream_id)
        .map(|entry| entry.generation == generation)
        .unwrap_or(false);
    if !ours {
        return Err("流已关闭或已过期".to_string());
    }
    let sent = match guard
        .engine
        .send_data(stream_id, data)
        .map_err(|error| error.to_string())?
    {
        SendOutcome::Sent(count) => count,
        SendOutcome::Blocked => 0,
    };
    let outbound = guard.engine.take_outbound();
    if !outbound.is_empty() {
        guard.client.push_frames(&outbound)?;
    }
    Ok(sent)
}

fn pump_close_stream(
    inner: &Arc<Mutex<PumpInner>>,
    stream_id: u32,
    generation: u64,
) -> Result<(), String> {
    let mut guard = inner.lock().map_err(|_| "隧道泵锁异常".to_string())?;
    let ours = guard
        .routes
        .get(&stream_id)
        .map(|entry| entry.generation == generation)
        .unwrap_or(false);
    if !ours {
        return Ok(());
    }
    guard
        .engine
        .close_stream(stream_id)
        .map_err(|error| error.to_string())?;
    let outbound = guard.engine.take_outbound();
    if !outbound.is_empty() {
        guard.client.push_frames(&outbound)?;
    }
    Ok(())
}

fn cleanup_stream(inner: &Arc<Mutex<PumpInner>>, stream_id: u32, generation: u64) {
    let Ok(mut guard) = inner.lock() else {
        return;
    };
    let ours = guard
        .routes
        .get(&stream_id)
        .map(|entry| entry.generation == generation)
        .unwrap_or(false);
    if !ours {
        return;
    }
    guard.routes.remove(&stream_id);
    let _ = guard.engine.reset_stream(stream_id);
    let outbound = guard.engine.take_outbound();
    if !outbound.is_empty() {
        let _ = guard.client.push_frames(&outbound);
    }
}

enum OpenFailure {
    Refused,
    Timeout,
    Closed,
}

fn wait_for_open(
    rx: &mpsc::Receiver<PumpEvent>,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<VecDeque<PumpEvent>, OpenFailure> {
    let deadline = Instant::now() + timeout;
    let mut prelude = VecDeque::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(OpenFailure::Closed);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(OpenFailure::Timeout);
        }
        let wait = (deadline - now).min(Duration::from_millis(100));
        match rx.recv_timeout(wait) {
            Ok(PumpEvent::Opened) => return Ok(prelude),
            Ok(PumpEvent::Reset) => return Err(OpenFailure::Refused),
            Ok(PumpEvent::Closed) => return Err(OpenFailure::Closed),
            Ok(other) => prelude.push_back(other),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(OpenFailure::Closed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocksCommandKind {
    Connect,
    Bind,
    UdpAssociate,
}

struct SocksRequest {
    kind: SocksCommandKind,
    host: String,
    port: u16,
    /// 本次连接认证使用的用户名（仅用户名密码认证成功时有值）。
    authenticated_username: Option<String>,
    /// BIND 请求通过 ATYP=0xF0 扩展携带的请求级策略覆盖。
    bind_override: Option<BindPolicyOverride>,
}

fn read_bind_policy_override(
    stream: &mut TcpStream,
) -> Result<BindPolicyOverride, SocksHandshakeError> {
    let mut length_buf = [0u8; 4];
    stream.read_exact(&mut length_buf).map_err(|error| {
        SocksHandshakeError::Other(format!("读取 BIND 策略扩展长度失败：{error}"))
    })?;
    let length = u32::from_be_bytes(length_buf) as usize;
    if length == 0 || length > 4096 {
        let _ = send_socks_reply(stream, 0x01);
        return Err(SocksHandshakeError::Other(
            "BIND 策略扩展长度非法（需 1-4096 字节）".to_string(),
        ));
    }
    let mut payload = vec![0u8; length];
    stream
        .read_exact(&mut payload)
        .map_err(|error| SocksHandshakeError::Other(format!("读取 BIND 策略扩展失败：{error}")))?;
    serde_json::from_slice::<BindPolicyOverride>(&payload).map_err(|error| {
        let _ = send_socks_reply(stream, 0x01);
        SocksHandshakeError::Other(format!("BIND 策略扩展 JSON 非法：{error}"))
    })
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn read_addr_tail(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16), String> {
    let host = match atyp {
        0x01 => {
            let mut bytes = [0u8; 4];
            stream
                .read_exact(&mut bytes)
                .map_err(|error| error.to_string())?;
            Ipv4Addr::from(bytes).to_string()
        }
        0x04 => {
            let mut bytes = [0u8; 16];
            stream
                .read_exact(&mut bytes)
                .map_err(|error| error.to_string())?;
            Ipv6Addr::from(bytes).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|error| error.to_string())?;
            if len[0] == 0 {
                return Err("目标域名为空".to_string());
            }
            let mut bytes = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut bytes)
                .map_err(|error| error.to_string())?;
            String::from_utf8(bytes).map_err(|_| "目标域名不是合法 UTF-8".to_string())?
        }
        other => {
            let _ = send_socks_reply(stream, 0x08);
            return Err(format!("未知地址类型：0x{other:02x}"));
        }
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .map_err(|error| error.to_string())?;
    Ok((host, u16::from_be_bytes(port)))
}

enum SocksHandshakeError {
    AuthFailed {
        reason: String,
        username: Option<String>,
    },
    AuthLocked,
    #[allow(dead_code)]
    Other(String),
}

/// SOCKS5 服务端握手（RFC 1928 + 可选 RFC 1929 用户名密码认证）。
fn server_socks5_handshake(
    stream: &mut TcpStream,
    credentials: Option<&(String, String)>,
    limiter: &AuthLimiter,
    source_ip: Option<IpAddr>,
) -> Result<SocksRequest, SocksHandshakeError> {
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|error| SocksHandshakeError::Other(format!("读取 SOCKS5 握手失败：{error}")))?;
    if greeting[0] != 0x05 {
        return Err(SocksHandshakeError::Other("非 SOCKS5 客户端".to_string()));
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream
        .read_exact(&mut methods)
        .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
    let mut authenticated_username = None;
    if let Some((username, password)) = credentials {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]);
            return Err(SocksHandshakeError::AuthFailed {
                reason: "客户端未提供用户名密码认证方式".to_string(),
                username: None,
            });
        }
        stream
            .write_all(&[0x05, 0x02])
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        // RFC 1929 子协商：VER(1) ULEN UNAME PLEN PASSWD
        let mut auth_head = [0u8; 2];
        stream
            .read_exact(&mut auth_head)
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        if auth_head[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err(SocksHandshakeError::AuthFailed {
                reason: "用户名密码认证版本错误".to_string(),
                username: None,
            });
        }
        let mut uname = vec![0u8; auth_head[1] as usize];
        stream
            .read_exact(&mut uname)
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        let mut plen = [0u8; 1];
        stream
            .read_exact(&mut plen)
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream
            .read_exact(&mut passwd)
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        let username_text = String::from_utf8_lossy(&uname).into_owned();
        if limiter.globally_locked().is_some()
            || limiter.locked_for_username(&username_text).is_some()
        {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err(SocksHandshakeError::AuthLocked);
        }
        // 渐进退避：连续认证失败后按 IP/用户名维度中较大的延迟阻塞本次认证。
        let backoff = limiter.backoff_delay(source_ip, Some(&username_text));
        if !backoff.is_zero() {
            thread::sleep(backoff);
        }
        if limiter.globally_locked().is_some()
            || limiter.locked_for_username(&username_text).is_some()
        {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err(SocksHandshakeError::AuthLocked);
        }
        let ok = constant_time_eq(&uname, username.as_bytes())
            && constant_time_eq(&passwd, password.as_bytes());
        if !ok {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err(SocksHandshakeError::AuthFailed {
                reason: "用户名或密码错误".to_string(),
                username: Some(username_text),
            });
        }
        stream
            .write_all(&[0x01, 0x00])
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
        authenticated_username = Some(username_text);
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xff]);
            return Err(SocksHandshakeError::AuthFailed {
                reason: "客户端不支持免认证".to_string(),
                username: None,
            });
        }
        stream
            .write_all(&[0x05, 0x00])
            .map_err(|error| SocksHandshakeError::Other(error.to_string()))?;
    }

    let mut request = [0u8; 4];
    stream
        .read_exact(&mut request)
        .map_err(|error| SocksHandshakeError::Other(format!("读取 SOCKS5 请求失败：{error}")))?;
    if request[0] != 0x05 || request[2] != 0x00 {
        return Err(SocksHandshakeError::Other(
            "SOCKS5 请求格式错误".to_string(),
        ));
    }
    let kind = match request[1] {
        0x01 => SocksCommandKind::Connect,
        0x02 => SocksCommandKind::Bind,
        0x03 => SocksCommandKind::UdpAssociate,
        other => {
            let _ = send_socks_reply(stream, 0x07);
            return Err(SocksHandshakeError::Other(format!(
                "不支持的 SOCKS5 命令：0x{other:02x}"
            )));
        }
    };
    let (host, port, bind_override) = if request[3] == 0xF0 {
        if kind != SocksCommandKind::Bind {
            let _ = send_socks_reply(stream, 0x08);
            return Err(SocksHandshakeError::Other(
                "ATYP 0xF0 仅支持 BIND 命令".to_string(),
            ));
        }
        let over = read_bind_policy_override(stream)?;
        let host = over
            .expect_host
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let port = over.expect_port.unwrap_or(0);
        (host, port, Some(over))
    } else {
        let (host, port) =
            read_addr_tail(stream, request[3]).map_err(SocksHandshakeError::Other)?;
        (host, port, None)
    };
    Ok(SocksRequest {
        kind,
        host,
        port,
        authenticated_username,
        bind_override,
    })
}

#[derive(Debug)]
enum TargetReject {
    Policy,
    ResolveFailed,
}

const DNS_CACHE_MAX_ENTRIES: usize = 256;

/// 多 IP 解析选择策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsPrefer {
    Any,
    Ipv4,
    Ipv6,
}

impl DnsPrefer {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "any" => Ok(Self::Any),
            "ipv4" => Ok(Self::Ipv4),
            "ipv6" => Ok(Self::Ipv6),
            other => Err(format!(
                "dnsPrefer 必须为 any / ipv4 / ipv6（当前：{other}）"
            )),
        }
    }
}

struct DnsCacheEntry {
    result: Result<Vec<IpAddr>, String>,
    expires_at: Instant,
}

/// 目标侧域名解析器：带正/负结果 TTL 缓存（按归一化 host 键）与多 IP 选择策略。
/// 缓存只保存目标侧解析结果；每次使用仍由 [`check_resolved_ips`] 对全部 IP 做策略复检。
struct DnsResolver {
    client: PhpCarrierClient,
    cache: Mutex<HashMap<String, DnsCacheEntry>>,
    positive_ttl: Option<Duration>,
    negative_ttl: Option<Duration>,
    prefer: DnsPrefer,
    round_robin: bool,
    next_index: AtomicU64,
}

impl DnsResolver {
    fn new(
        client: PhpCarrierClient,
        positive_ttl: Option<Duration>,
        negative_ttl: Option<Duration>,
        prefer: DnsPrefer,
        round_robin: bool,
    ) -> Self {
        Self {
            client,
            cache: Mutex::new(HashMap::new()),
            positive_ttl,
            negative_ttl,
            prefer,
            round_robin,
            next_index: AtomicU64::new(0),
        }
    }

    fn normalize_host(host: &str) -> String {
        host.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    fn cached(&self, key: &str) -> Option<Result<Vec<IpAddr>, String>> {
        if self.positive_ttl.is_none() && self.negative_ttl.is_none() {
            return None;
        }
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get(key)?;
        if Instant::now() < entry.expires_at {
            return Some(entry.result.clone());
        }
        cache.remove(key);
        None
    }

    fn store(&self, key: &str, result: &Result<Vec<IpAddr>, String>) {
        let negative = result.as_ref().map_or(true, |ips| ips.is_empty());
        let ttl = if negative {
            self.negative_ttl
        } else {
            self.positive_ttl
        };
        let Some(ttl) = ttl else {
            return;
        };
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let now = Instant::now();
        if !cache.contains_key(key) && cache.len() >= DNS_CACHE_MAX_ENTRIES {
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= DNS_CACHE_MAX_ENTRIES
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(host, _)| host.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            key.to_string(),
            DnsCacheEntry {
                result: result.clone(),
                expires_at: now + ttl,
            },
        );
    }

    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let key = Self::normalize_host(host);
        if let Some(hit) = self.cached(&key) {
            return hit;
        }
        let result = self.client.resolve_host(&key);
        self.store(&key, &result);
        result
    }

    fn pinned(&self, guard: &TargetGuard, host: &str) -> Result<String, TargetReject> {
        let ips = self
            .resolve_host(host)
            .map_err(|_| TargetReject::ResolveFailed)?;
        let index = if self.round_robin {
            let seq = self.next_index.fetch_add(1, Ordering::Relaxed);
            Some(usize::try_from(seq).unwrap_or(usize::MAX))
        } else {
            None
        };
        check_resolved_ips(guard, host, &ips, self.prefer, index).map_err(|_| TargetReject::Policy)
    }
}

/// 对目标侧解析返回的 IP 列表逐个做策略复检（元数据/链路本地 + CIDR 白/黑名单）。
/// 要求**所有**解析结果都通过，任一被拒绝即拒绝该域名，避免多 A 记录集合绕过；
/// 通过后按 `prefer` 策略选择候选族（优选族为空时回退全部），再按
/// `round_robin_index`（`None` 取首个）选出固定连接 IP。
fn check_resolved_ips(
    guard: &TargetGuard,
    host: &str,
    ips: &[IpAddr],
    prefer: DnsPrefer,
    round_robin_index: Option<usize>,
) -> Result<String, String> {
    if ips.is_empty() {
        return Err(format!("域名 {host} 未解析到任何 IP"));
    }
    for ip in ips {
        let text = ip.to_string();
        guard
            .check(&text)
            .map_err(|reason| format!("域名 {host} 解析得到的 {text} 未通过策略复检：{reason}"))?;
    }
    let preferred: Vec<IpAddr> = match prefer {
        DnsPrefer::Any => ips.to_vec(),
        DnsPrefer::Ipv4 => {
            let v4: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv4()).collect();
            if v4.is_empty() { ips.to_vec() } else { v4 }
        }
        DnsPrefer::Ipv6 => {
            let v6: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv6()).collect();
            if v6.is_empty() { ips.to_vec() } else { v6 }
        }
    };
    let chosen = match round_robin_index {
        Some(index) => preferred[index % preferred.len()],
        None => preferred[0],
    };
    Ok(chosen.to_string())
}

/// 将 SOCKS5 请求目标解析为可固定连接的 IP：
/// - IP 字面量直接走 `TargetGuard`；
/// - 域名先由目标侧 PHP 端点解析（经 TTL 缓存），再对全部解析 IP 做策略复检，
///   按解析策略选出固定 IP。
fn resolve_pinned_target(ctx: &ConnectionContext, host: &str) -> Result<String, TargetReject> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        ctx.guard
            .check(&ip.to_string())
            .map_err(|_| TargetReject::Policy)?;
        return Ok(ip.to_string());
    }
    if is_forbidden_target(host) {
        return Err(TargetReject::Policy);
    }
    ctx.dns.pinned(&ctx.guard, host)
}

fn sanitize_username(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).take(64).collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[allow(clippy::too_many_arguments)] // 告警字段固定，拆结构体只增加调用噪声
fn emit_auth_alert(
    ctx: &ConnectionContext,
    kind: SocksAuditKind,
    scope: SocksAuditScope,
    source: String,
    username: Option<String>,
    attempts: u32,
    max_attempts: u32,
    lockout_secs: u64,
    message: String,
) {
    if let Some(sink) = &ctx.audit {
        sink(SocksAuditAlert {
            kind,
            scope,
            tunnel_id: ctx.tunnel_id.clone(),
            source,
            username,
            attempts,
            max_attempts,
            lockout_secs,
            message,
        });
    }
}

fn handle_client(mut client: TcpStream, ctx: Arc<ConnectionContext>) {
    let peer = client.peer_addr().ok();
    if ctx.auth_limiter.globally_locked().is_some() {
        // 全局阈值锁定期间所有新连接直接断开，不再消耗认证负载也不重复刷审计。
        return;
    }
    if let Some(addr) = peer
        && ctx.auth_limiter.locked_for_ip(addr.ip()).is_some()
    {
        // 锁定期间直接断开，不再消耗认证负载也不重复刷审计。
        return;
    }
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match server_socks5_handshake(
        &mut client,
        ctx.credentials.as_ref(),
        &ctx.auth_limiter,
        peer.map(|addr| addr.ip()),
    ) {
        Ok(request) => {
            if let Some(addr) = peer {
                ctx.auth_limiter
                    .record_success(addr.ip(), request.authenticated_username.as_deref());
            }
            request
        }
        Err(SocksHandshakeError::AuthFailed { reason, username }) => {
            if let Some(addr) = peer {
                let source = addr.to_string();
                let display_username = username.as_deref().and_then(sanitize_username);
                let outcome = ctx
                    .auth_limiter
                    .record_failure(addr.ip(), username.as_deref());
                let (scope, attempts, max_attempts) = if outcome.ip_max > 0 {
                    (SocksAuditScope::Ip, outcome.ip_attempts, outcome.ip_max)
                } else if outcome.username_max > 0 && username.is_some() {
                    (
                        SocksAuditScope::Username,
                        outcome.username_attempts,
                        outcome.username_max,
                    )
                } else if outcome.global_max > 0 {
                    (
                        SocksAuditScope::Global,
                        outcome.global_attempts,
                        outcome.global_max,
                    )
                } else {
                    (SocksAuditScope::Ip, 0, 0)
                };
                let message = if max_attempts == 0 {
                    format!("SOCKS5 认证失败：{reason}（限速已关闭）")
                } else {
                    match scope {
                        SocksAuditScope::Ip => format!(
                            "SOCKS5 认证失败：{reason}（IP 第 {attempts}/{max_attempts} 次）"
                        ),
                        SocksAuditScope::Username => format!(
                            "SOCKS5 认证失败：{reason}（用户名 第 {attempts}/{max_attempts} 次）"
                        ),
                        SocksAuditScope::Global => format!(
                            "SOCKS5 认证失败：{reason}（全局第 {attempts}/{max_attempts} 次）"
                        ),
                    }
                };
                emit_auth_alert(
                    &ctx,
                    SocksAuditKind::AuthFailed,
                    scope,
                    source.clone(),
                    display_username.clone(),
                    attempts,
                    max_attempts,
                    0,
                    message,
                );
                let lockout_secs = ctx.auth_limiter.lockout_secs();
                if outcome.ip_locked {
                    emit_auth_alert(
                        &ctx,
                        SocksAuditKind::AuthLockout,
                        SocksAuditScope::Ip,
                        source.clone(),
                        display_username.clone(),
                        outcome.ip_attempts,
                        outcome.ip_max,
                        lockout_secs,
                        format!(
                            "SOCKS5 认证失败达到阈值 {}/{} 次，源 IP 已临时锁定 {}s",
                            outcome.ip_attempts, outcome.ip_max, lockout_secs
                        ),
                    );
                }
                if outcome.global_locked {
                    let attempts = if outcome.global_attempts == 0 {
                        outcome.global_max
                    } else {
                        outcome.global_attempts
                    };
                    emit_auth_alert(
                        &ctx,
                        SocksAuditKind::AuthLockout,
                        SocksAuditScope::Global,
                        source.clone(),
                        display_username.clone(),
                        attempts,
                        outcome.global_max,
                        lockout_secs,
                        format!(
                            "SOCKS5 全局认证失败达到阈值 {}/{} 次，已全局锁定认证 {}s",
                            attempts, outcome.global_max, lockout_secs
                        ),
                    );
                }
                if outcome.username_locked {
                    let label = display_username.clone().unwrap_or_else(|| "-".to_string());
                    let message = format!(
                        "用户名 {label} 认证失败达到阈值 {}/{} 次，该用户名已临时锁定 {}s",
                        outcome.username_attempts, outcome.username_max, lockout_secs
                    );
                    emit_auth_alert(
                        &ctx,
                        SocksAuditKind::AuthLockout,
                        SocksAuditScope::Username,
                        source,
                        display_username,
                        outcome.username_attempts,
                        outcome.username_max,
                        lockout_secs,
                        message,
                    );
                }
            }
            return;
        }
        Err(SocksHandshakeError::AuthLocked) => return,
        Err(SocksHandshakeError::Other(_)) => return,
    };
    match request.kind {
        SocksCommandKind::Connect => {
            handle_connect(client, ctx, request.host, request.port);
        }
        SocksCommandKind::Bind => {
            handle_bind(
                client,
                ctx,
                request.host,
                request.port,
                request.bind_override,
            );
        }
        SocksCommandKind::UdpAssociate => {
            handle_udp_associate(client, ctx);
        }
    }
}

fn send_socks_reply_addr(
    stream: &mut TcpStream,
    code: u8,
    addr: Option<SocketAddr>,
) -> io::Result<()> {
    let mut out = vec![0x05, code, 0x00];
    match addr {
        Some(SocketAddr::V4(addr)) => {
            out.push(0x01);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Some(SocketAddr::V6(addr)) => {
            out.push(0x04);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        None => {
            out.push(0x01);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    stream.write_all(&out)
}

fn handle_connect(mut client: TcpStream, ctx: Arc<ConnectionContext>, host: String, port: u16) {
    if port == 0 {
        let _ = send_socks_reply(&mut client, 0x02);
        return;
    }
    let connect_host = match resolve_pinned_target(&ctx, &host) {
        Ok(ip) => ip,
        Err(TargetReject::Policy) => {
            let _ = send_socks_reply(&mut client, 0x02);
            return;
        }
        Err(TargetReject::ResolveFailed) => {
            let _ = send_socks_reply(&mut client, 0x04);
            return;
        }
    };
    let target = target_address(&connect_host, port);
    let (stream_id, generation, rx) = match open_pump_stream(&ctx.inner, &target) {
        Ok(value) => value,
        Err(_) => {
            let _ = send_socks_reply(&mut client, 0x01);
            return;
        }
    };
    let events = match wait_for_open(&rx, OPEN_TIMEOUT, &ctx.stop) {
        Ok(prelude) => prelude,
        Err(OpenFailure::Refused) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x05);
            return;
        }
        Err(OpenFailure::Timeout) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x04);
            return;
        }
        Err(OpenFailure::Closed) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x01);
            return;
        }
    };
    if send_socks_reply(&mut client, 0x00).is_err() {
        cleanup_stream(&ctx.inner, stream_id, generation);
        return;
    }
    bridge_stream(
        client,
        &ctx,
        stream_id,
        generation,
        rx,
        events,
        BridgeOptions {
            from_tunnel: Vec::new(),
            to_tunnel: Vec::new(),
            idle_timeout: None,
        },
    );
}

struct BridgeOptions {
    /// 已解出的首段下行数据（BIND 对端可能抢跑）。
    from_tunnel: Vec<u8>,
    /// 对端确认前本地已写入的待发数据。
    to_tunnel: Vec<u8>,
    /// 空闲超时（BIND 启用；CONNECT 为 None）。
    idle_timeout: Option<Duration>,
}

/// 把本地 SOCKS5 TCP 连接与一条逻辑流双向桥接（CONNECT / BIND 建立后共用）。
fn bridge_stream(
    mut client: TcpStream,
    ctx: &ConnectionContext,
    stream_id: u32,
    generation: u64,
    rx: mpsc::Receiver<PumpEvent>,
    mut events: VecDeque<PumpEvent>,
    options: BridgeOptions,
) {
    let BridgeOptions {
        from_tunnel: initial_from_tunnel,
        to_tunnel: initial_to_tunnel,
        idle_timeout,
    } = options;
    let _ = client.set_read_timeout(Some(LOCAL_READ_POLL));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));
    if !initial_from_tunnel.is_empty() && client.write_all(&initial_from_tunnel).is_err() {
        cleanup_stream(&ctx.inner, stream_id, generation);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }
    let mut pending: Vec<u8> = initial_to_tunnel;
    let mut pending_offset = 0usize;
    let mut local_fin = false;
    let mut local_fin_sent = false;
    let mut remote_fin = false;
    let mut last_activity = Instant::now();

    'bridge: loop {
        if ctx.stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(limit) = idle_timeout
            && last_activity.elapsed() >= limit
        {
            break;
        }
        // 1) 投递隧道下行事件（Data / Fin / Reset / Closed）
        loop {
            let event = if let Some(event) = events.pop_front() {
                Some(event)
            } else {
                match rx.try_recv() {
                    Ok(event) => Some(event),
                    Err(mpsc::TryRecvError::Empty) => None,
                    Err(mpsc::TryRecvError::Disconnected) => break 'bridge,
                }
            };
            let Some(event) = event else { break };
            match event {
                PumpEvent::Opened | PumpEvent::WindowUpdated => {}
                PumpEvent::Data(bytes) => {
                    last_activity = Instant::now();
                    if client.write_all(&bytes).is_err() {
                        break 'bridge;
                    }
                }
                PumpEvent::Fin => {
                    if !remote_fin {
                        remote_fin = true;
                        let _ = client.shutdown(Shutdown::Write);
                    }
                }
                PumpEvent::Reset | PumpEvent::Closed => break 'bridge,
            }
        }
        // 2) 窗口允许时继续发送待发缓冲
        if pending_offset < pending.len() {
            match pump_send(
                &ctx.inner,
                stream_id,
                generation,
                &pending[pending_offset..],
            ) {
                Ok(0) => {}
                Ok(sent) => {
                    pending_offset += sent;
                    if pending_offset >= pending.len() {
                        pending.clear();
                        pending_offset = 0;
                    }
                }
                Err(_) => break 'bridge,
            }
        }
        // 3) 本地发送方向 EOF：待发缓冲清空后发 HALF_CLOSE
        if local_fin && !local_fin_sent && pending.is_empty() {
            if pump_close_stream(&ctx.inner, stream_id, generation).is_err() {
                break 'bridge;
            }
            local_fin_sent = true;
        }
        if local_fin && local_fin_sent && remote_fin && pending.is_empty() {
            break;
        }
        // 4) 读取本地连接（阻塞最多 LOCAL_READ_POLL）
        let pending_len = pending.len().saturating_sub(pending_offset);
        let did_read = if !local_fin && pending_len < MAX_PENDING_UPSTREAM {
            let mut buf = [0u8; 16 * 1024];
            match client.read(&mut buf) {
                Ok(0) => {
                    local_fin = true;
                    if pending.is_empty() {
                        if pump_close_stream(&ctx.inner, stream_id, generation).is_err() {
                            break 'bridge;
                        }
                        local_fin_sent = true;
                    }
                    true
                }
                Ok(count) => {
                    last_activity = Instant::now();
                    if pending.is_empty() {
                        match pump_send(&ctx.inner, stream_id, generation, &buf[..count]) {
                            Ok(0) => pending.extend_from_slice(&buf[..count]),
                            Ok(sent) if sent < count => {
                                pending.extend_from_slice(&buf[sent..count]);
                            }
                            Ok(_) => {}
                            Err(_) => break 'bridge,
                        }
                    } else {
                        pending.extend_from_slice(&buf[..count]);
                    }
                    true
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    true
                }
                Err(_) => break 'bridge,
            }
        } else {
            false
        };
        if !did_read {
            match rx.recv_timeout(LOCAL_READ_POLL) {
                Ok(event) => events.push_back(event),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break 'bridge,
            }
        }
    }
    cleanup_stream(&ctx.inner, stream_id, generation);
    let _ = client.shutdown(Shutdown::Both);
}

fn take_bind_record(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, String> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let length = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if length > 4096 {
        return Err("BIND 控制记录过长".to_string());
    }
    if buf.len() < 5 + length {
        return Ok(None);
    }
    let tag = buf[0];
    let payload = buf[5..5 + length].to_vec();
    buf.drain(..5 + length);
    Ok(Some((tag, payload)))
}

fn parse_bind_addr(payload: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(payload)
        .ok()?
        .trim()
        .parse::<SocketAddr>()
        .ok()
}

fn parse_bind_peer(payload: &[u8]) -> Option<(u32, SocketAddr)> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    let (candidate, addr) = text.split_once(' ')?;
    Some((
        candidate.parse::<u32>().ok()?,
        addr.trim().parse::<SocketAddr>().ok()?,
    ))
}

fn bind_decision(tag: u8, candidate_id: u32) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = tag;
    out[4] = 4;
    out[5..9].copy_from_slice(&candidate_id.to_be_bytes());
    out
}

enum BindPeerReject {
    /// 守卫/对端 CIDR/端口策略拒绝：该候选对端被关闭，监听继续等待后续入站连接。
    Policy,
    /// 期望对端不匹配或域名解析失败：整个 BIND 以该 SOCKS 应答码失败结束。
    Mismatch(u8),
}

fn validate_bind_peer(
    ctx: &ConnectionContext,
    peer_policy: &BindPeerPolicy,
    expected_host: &str,
    expected_port: u16,
    peer: SocketAddr,
) -> Result<(), BindPeerReject> {
    if ctx.guard.check(&peer.ip().to_string()).is_err() {
        return Err(BindPeerReject::Policy);
    }
    if peer_policy.check(peer).is_err() {
        return Err(BindPeerReject::Policy);
    }
    if expected_port != 0 && peer.port() != expected_port {
        return Err(BindPeerReject::Mismatch(0x02));
    }
    let wildcard = expected_host.is_empty() || expected_host == "0.0.0.0" || expected_host == "::";
    if wildcard {
        return Ok(());
    }
    if let Ok(ip) = expected_host.parse::<IpAddr>() {
        if peer.ip() == ip {
            return Ok(());
        }
        return Err(BindPeerReject::Mismatch(0x02));
    }
    match ctx.dns.resolve_host(expected_host) {
        Ok(ips) if ips.iter().any(|ip| *ip == peer.ip()) => Ok(()),
        Ok(_) => Err(BindPeerReject::Mismatch(0x02)),
        Err(_) => Err(BindPeerReject::Mismatch(0x04)),
    }
}

/// SOCKS5 BIND（RFC 1928 CMD=0x02）：在目标侧（PHP daemon）随机端口监听，接受远端
/// 入站连接后回第二应答并把 SOCKS 客户端与该连接双向桥接。
///
/// 与控制流的约定：BIND 逻辑流的 daemon→client 字节流以控制记录开头——
/// `tag(1) + len(4, 大端) + payload`；tag=1 为目标侧绑定地址，tag=2 为首个入站
/// 对端地址；此后字节流为对端原始数据（不再分帧）。
fn handle_bind(
    mut client: TcpStream,
    ctx: Arc<ConnectionContext>,
    expected_host: String,
    expected_port: u16,
    bind_override: Option<BindPolicyOverride>,
) {
    if !ctx.daemon_enabled {
        let _ = send_socks_reply(&mut client, 0x07);
        return;
    }
    let effective = match merge_bind_policy(
        &ctx.bind_peer_policy,
        ctx.bind_idle_timeout,
        &ctx.bind_host,
        ctx.bind_max_pending_peers,
        ctx.bind_candidate_timeout,
        bind_override.as_ref(),
    ) {
        Ok(effective) => effective,
        Err(_) => {
            let _ = send_socks_reply(&mut client, 0x01);
            return;
        }
    };
    let bind_target = bind_open_target(
        &effective.bind_host,
        effective.max_pending_peers,
        effective.candidate_timeout,
    );
    let (stream_id, generation, rx) = match open_pump_stream(&ctx.inner, &bind_target) {
        Ok(value) => value,
        Err(_) => {
            let _ = send_socks_reply(&mut client, 0x01);
            return;
        }
    };
    let mut events = match wait_for_open(&rx, OPEN_TIMEOUT, &ctx.stop) {
        Ok(prelude) => prelude,
        Err(OpenFailure::Refused) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x05);
            return;
        }
        Err(OpenFailure::Timeout) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x04);
            return;
        }
        Err(OpenFailure::Closed) => {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply(&mut client, 0x01);
            return;
        }
    };
    let mut recv_buf: Vec<u8> = Vec::new();

    // 等待 BOUND 控制记录（目标侧绑定地址）
    let bound_deadline = Instant::now() + OPEN_TIMEOUT;
    let bound_addr = loop {
        match take_bind_record(&mut recv_buf) {
            Ok(Some((1, payload))) => {
                if let Some(addr) = parse_bind_addr(&payload) {
                    break addr;
                }
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply(&mut client, 0x01);
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) => {}
            Err(_) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply(&mut client, 0x01);
                return;
            }
        }
        let event = if let Some(event) = events.pop_front() {
            Some(event)
        } else {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(event) => Some(event),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    cleanup_stream(&ctx.inner, stream_id, generation);
                    let _ = send_socks_reply(&mut client, 0x01);
                    return;
                }
            }
        };
        match event {
            Some(PumpEvent::Data(bytes)) => recv_buf.extend_from_slice(&bytes),
            Some(PumpEvent::Reset) | Some(PumpEvent::Closed) | Some(PumpEvent::Fin) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply(&mut client, 0x01);
                return;
            }
            Some(_) => {}
            None => {
                if Instant::now() >= bound_deadline {
                    cleanup_stream(&ctx.inner, stream_id, generation);
                    let _ = send_socks_reply(&mut client, 0x04);
                    return;
                }
            }
        }
    };
    if send_socks_reply_addr(&mut client, 0x00, Some(bound_addr)).is_err() {
        cleanup_stream(&ctx.inner, stream_id, generation);
        return;
    }
    let _ = client.set_read_timeout(Some(LOCAL_READ_POLL));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    // 等待对端入站（PEER 控制记录）；同时检测 SOCKS 客户端断开并缓存抢跑数据
    let mut early_client = Vec::new();
    let mut peer_deadline = effective.idle_timeout.map(|limit| Instant::now() + limit);
    let peer = 'wait_peer: loop {
        match take_bind_record(&mut recv_buf) {
            Ok(Some((2, payload))) => {
                if let Some((candidate_id, addr)) = parse_bind_peer(&payload) {
                    match validate_bind_peer(
                        &ctx,
                        &effective.peer_policy,
                        &expected_host,
                        expected_port,
                        addr,
                    ) {
                        Ok(()) => {
                            // 通知 daemon 接受该候选对端，开始将其 socket 作为桥接端
                            if pump_send(
                                &ctx.inner,
                                stream_id,
                                generation,
                                &bind_decision(1, candidate_id),
                            )
                            .is_err()
                            {
                                cleanup_stream(&ctx.inner, stream_id, generation);
                                return;
                            }
                            break 'wait_peer addr;
                        }
                        Err(BindPeerReject::Policy) => {
                            // 策略拒绝该候选：关闭它并继续等待队列中的后续候选
                            if pump_send(
                                &ctx.inner,
                                stream_id,
                                generation,
                                &bind_decision(2, candidate_id),
                            )
                            .is_err()
                            {
                                cleanup_stream(&ctx.inner, stream_id, generation);
                                return;
                            }
                            recv_buf.clear();
                            peer_deadline =
                                effective.idle_timeout.map(|limit| Instant::now() + limit);
                            continue 'wait_peer;
                        }
                        Err(BindPeerReject::Mismatch(code)) => {
                            cleanup_stream(&ctx.inner, stream_id, generation);
                            let _ = send_socks_reply_addr(&mut client, code, None);
                            return;
                        }
                    }
                }
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply_addr(&mut client, 0x01, None);
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) => {}
            Err(_) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply_addr(&mut client, 0x01, None);
                return;
            }
        }
        if ctx.stop.load(Ordering::Relaxed)
            || peer_deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            cleanup_stream(&ctx.inner, stream_id, generation);
            let _ = send_socks_reply_addr(&mut client, 0x04, None);
            return;
        }
        // 检查 SOCKS 客户端：断开则放弃，抢跑字节暂存
        let mut client_buf = [0u8; 4096];
        match client.read(&mut client_buf) {
            Ok(0) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                return;
            }
            Ok(count) => {
                if early_client.len() < MAX_PENDING_UPSTREAM {
                    early_client.extend_from_slice(&client_buf[..count]);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                return;
            }
        }
        // 从隧道事件队列取一条处理（若其中已含 PEER 记录，下一轮开头解析即退出）
        let event = if let Some(event) = events.pop_front() {
            Some(event)
        } else {
            match rx.try_recv() {
                Ok(event) => Some(event),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    cleanup_stream(&ctx.inner, stream_id, generation);
                    let _ = send_socks_reply_addr(&mut client, 0x01, None);
                    return;
                }
            }
        };
        match event {
            Some(PumpEvent::Data(bytes)) => recv_buf.extend_from_slice(&bytes),
            Some(PumpEvent::Reset) | Some(PumpEvent::Closed) | Some(PumpEvent::Fin) => {
                cleanup_stream(&ctx.inner, stream_id, generation);
                let _ = send_socks_reply_addr(&mut client, 0x01, None);
                return;
            }
            _ => {}
        }
    };

    if send_socks_reply_addr(&mut client, 0x00, Some(peer)).is_err() {
        cleanup_stream(&ctx.inner, stream_id, generation);
        return;
    }
    let leftover_from_tunnel = std::mem::take(&mut recv_buf);
    bridge_stream(
        client,
        &ctx,
        stream_id,
        generation,
        rx,
        events,
        BridgeOptions {
            from_tunnel: leftover_from_tunnel,
            to_tunnel: early_client,
            idle_timeout: effective.idle_timeout,
        },
    );
}

struct UdpTargetState {
    stream_id: u32,
    generation: u64,
    rx: mpsc::Receiver<PumpEvent>,
    opened: bool,
    pending_out: Vec<u8>,
    pending_offset: usize,
    recv_buf: Vec<u8>,
    host: String,
    port: u16,
    /// 该目标伪流最近一次收发活动时间（用于空闲回收与 LRU 淘汰）。
    last_activity: Instant,
}

fn parse_udp_datagram(buf: &[u8]) -> Option<(String, u16, Vec<u8>)> {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
        return None;
    }
    let mut index = 4usize;
    let host = match buf[3] {
        0x01 => {
            if buf.len() < index + 4 {
                return None;
            }
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&buf[index..index + 4]);
            index += 4;
            Ipv4Addr::from(bytes).to_string()
        }
        0x04 => {
            if buf.len() < index + 16 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&buf[index..index + 16]);
            index += 16;
            Ipv6Addr::from(bytes).to_string()
        }
        0x03 => {
            if buf.len() < index + 1 {
                return None;
            }
            let length = buf[index] as usize;
            index += 1;
            if length == 0 || buf.len() < index + length {
                return None;
            }
            let host = std::str::from_utf8(&buf[index..index + length])
                .ok()?
                .to_string();
            index += length;
            host
        }
        _ => return None,
    };
    if buf.len() < index + 2 {
        return None;
    }
    let port = u16::from_be_bytes([buf[index], buf[index + 1]]);
    index += 2;
    Some((host, port, buf[index..].to_vec()))
}

fn encode_udp_response(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8, 0u8, 0u8];
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ipv4.octets());
    } else if let Ok(ipv6) = host.parse::<Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ipv6.octets());
    } else {
        out.push(0x03);
        let bytes = host.as_bytes();
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn handle_udp_associate(mut control: TcpStream, ctx: Arc<ConnectionContext>) {
    if !ctx.daemon_enabled {
        let _ = send_socks_reply(&mut control, 0x07);
        return;
    }
    let udp = match UdpSocket::bind(("127.0.0.1", 0)) {
        Ok(socket) => socket,
        Err(_) => {
            let _ = send_socks_reply(&mut control, 0x01);
            return;
        }
    };
    let _ = udp.set_nonblocking(true);
    let relay_port = match udp.local_addr() {
        Ok(addr) => addr.port(),
        Err(_) => {
            let _ = send_socks_reply(&mut control, 0x01);
            return;
        }
    };
    let mut reply = [0u8; 10];
    reply[..2].copy_from_slice(&[0x05, 0x00]);
    reply[3] = 0x01;
    reply[4..8].copy_from_slice(&[127, 0, 0, 1]);
    reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
    if control.write_all(&reply).is_err() {
        return;
    }
    let _ = control.set_read_timeout(Some(LOCAL_READ_POLL));

    let mut client_addr: Option<SocketAddr> = None;
    let mut streams: HashMap<String, UdpTargetState> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut last_activity = Instant::now();

    loop {
        if ctx.stop.load(Ordering::Relaxed) {
            break;
        }
        if ctx
            .udp_idle_timeout
            .is_some_and(|limit| last_activity.elapsed() >= limit)
        {
            break;
        }
        let mut control_buf = [0u8; 256];
        match control.read(&mut control_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
        // 接收客户端 UDP 数据报并编码进对应目标的伪流
        loop {
            match udp.recv_from(&mut buf) {
                Ok((count, source)) => {
                    if let Some(expected) = client_addr {
                        if expected != source {
                            continue;
                        }
                    } else {
                        client_addr = Some(source);
                    }
                    let Some((host, port, payload)) = parse_udp_datagram(&buf[..count]) else {
                        continue;
                    };
                    if port == 0 {
                        continue;
                    }
                    last_activity = Instant::now();
                    let connect_host = match resolve_pinned_target(&ctx, &host) {
                        Ok(ip) => ip,
                        Err(_) => continue,
                    };
                    let target = target_address(&host, port);
                    if !streams.contains_key(&target) {
                        if streams.len() >= ctx.udp_max_targets as usize
                            && let Some(oldest) = streams
                                .iter()
                                .min_by_key(|(_, state)| state.last_activity)
                                .map(|(key, _)| key.clone())
                            && let Some(state) = streams.remove(&oldest)
                        {
                            cleanup_stream(&ctx.inner, state.stream_id, state.generation);
                        }
                        let stream_target = format!("udp:{}", target_address(&connect_host, port));
                        match open_pump_stream(&ctx.inner, &stream_target) {
                            Ok((stream_id, generation, rx)) => {
                                streams.insert(
                                    target.clone(),
                                    UdpTargetState {
                                        stream_id,
                                        generation,
                                        rx,
                                        opened: false,
                                        pending_out: Vec::new(),
                                        pending_offset: 0,
                                        recv_buf: Vec::new(),
                                        host: host.clone(),
                                        port,
                                        last_activity: Instant::now(),
                                    },
                                );
                            }
                            Err(_) => continue,
                        }
                    }
                    if let Some(state) = streams.get_mut(&target) {
                        let pending_len =
                            state.pending_out.len().saturating_sub(state.pending_offset);
                        if pending_len + 4 + payload.len() > MAX_PENDING_UPSTREAM {
                            continue;
                        }
                        state.last_activity = Instant::now();
                        state
                            .pending_out
                            .extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        state.pending_out.extend_from_slice(&payload);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let keys: Vec<String> = streams.keys().cloned().collect();
        for key in keys {
            let mut remove = false;
            if let Some(state) = streams.get_mut(&key) {
                loop {
                    match state.rx.try_recv() {
                        Ok(PumpEvent::Opened) => state.opened = true,
                        Ok(PumpEvent::Data(bytes)) => state.recv_buf.extend_from_slice(&bytes),
                        Ok(PumpEvent::Reset) | Ok(PumpEvent::Closed) => {
                            remove = true;
                            break;
                        }
                        Ok(PumpEvent::Fin) | Ok(PumpEvent::WindowUpdated) => {}
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            remove = true;
                            break;
                        }
                    }
                }
                if !remove {
                    while state.recv_buf.len() >= 4 {
                        let length = u32::from_be_bytes([
                            state.recv_buf[0],
                            state.recv_buf[1],
                            state.recv_buf[2],
                            state.recv_buf[3],
                        ]) as usize;
                        if length > 65507 {
                            remove = true;
                            break;
                        }
                        if state.recv_buf.len() < 4 + length {
                            break;
                        }
                        let payload = state.recv_buf[4..4 + length].to_vec();
                        state.recv_buf.drain(..4 + length);
                        let now = Instant::now();
                        state.last_activity = now;
                        last_activity = now;
                        if let Some(addr) = client_addr {
                            let packet = encode_udp_response(&state.host, state.port, &payload);
                            let _ = udp.send_to(&packet, addr);
                        }
                    }
                }
                if !remove && state.opened {
                    loop {
                        if state.pending_offset >= state.pending_out.len() {
                            state.pending_out.clear();
                            state.pending_offset = 0;
                            break;
                        }
                        match pump_send(
                            &ctx.inner,
                            state.stream_id,
                            state.generation,
                            &state.pending_out[state.pending_offset..],
                        ) {
                            Ok(0) => break,
                            Ok(sent) => {
                                state.pending_offset += sent;
                            }
                            Err(_) => {
                                remove = true;
                                break;
                            }
                        }
                    }
                }
            }
            if remove && let Some(state) = streams.remove(&key) {
                cleanup_stream(&ctx.inner, state.stream_id, state.generation);
            }
        }
        if let Some(limit) = ctx.udp_target_idle_timeout {
            let expired: Vec<String> = streams
                .iter()
                .filter(|(_, state)| state.last_activity.elapsed() >= limit)
                .map(|(key, _)| key.clone())
                .collect();
            for key in expired {
                if let Some(state) = streams.remove(&key) {
                    cleanup_stream(&ctx.inner, state.stream_id, state.generation);
                }
            }
        }
    }
    for (_, state) in streams.drain() {
        cleanup_stream(&ctx.inner, state.stream_id, state.generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::frame::Frame;
    use crate::tunnel::test_util::*;
    use crate::tunnel::webshell::deploy_php_carrier;
    use dosword_sdk::domain::AppSettings;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    fn deploy_socks_test_carrier(
        label: &str,
    ) -> Option<(PhpServer, crate::tunnel::webshell::DeployedCarrier)> {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return None;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-socks5-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        assert!(deployed.persistent, "BIND 需要常驻 PHP 端点");
        Some((server, deployed))
    }

    fn deploy_cgi_socks_test_carrier(
        runtime: crate::tunnel::webshell::TunnelRuntime,
    ) -> Option<(CgiServer, crate::tunnel::webshell::DeployedCarrier)> {
        if cfg!(windows) {
            return None;
        }
        let need_node = runtime == crate::tunnel::webshell::TunnelRuntime::Node;
        let bins: &[&str] = if need_node {
            &["python3", "node"]
        } else {
            &["python3"]
        };
        for bin in bins {
            let available = std::process::Command::new(bin)
                .arg("--version")
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false);
            if !available {
                eprintln!("跳过：未检测到 {bin}");
                return None;
            }
        }
        let root = std::env::temp_dir().join(format!(
            "dsw-socks5-{}-{}",
            runtime.label().to_ascii_lowercase(),
            uuid::Uuid::new_v4().simple()
        ));
        let cgi_bin = root.join("cgi-bin");
        std::fs::create_dir_all(&cgi_bin).unwrap();
        let server = CgiServer::start(root);
        let shell_endpoint = format!(
            "http://127.0.0.1:{}/cgi-bin/shell.{}",
            server.port,
            runtime.extension()
        );
        let settings = AppSettings::default();
        let deployed = crate::tunnel::webshell::deploy_tunnel_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            Some(cgi_bin.to_str().unwrap()),
            None,
            None,
        )
        .expect("部署 CGI 运行时隧道端点");
        assert_eq!(deployed.runtime, runtime);
        Some((server, deployed))
    }

    /// 直接驱动 MuxEngine + 常驻 PHP 载体，用于验证 BIND 目标侧队列行为（不经过本地 SOCKS 自动决策）。
    struct RawBindSession {
        engine: MuxEngine,
        client: PhpCarrierClient,
        rx: mpsc::Receiver<Frame>,
        stop: Arc<AtomicBool>,
        stream_id: u32,
        recv_buf: Vec<u8>,
        pull_handle: Option<thread::JoinHandle<()>>,
        finished: bool,
    }

    impl RawBindSession {
        fn open(client: &PhpCarrierClient, target: &str) -> Self {
            let mut engine = MuxEngine::new(client.wire_id(), Role::Client, MuxConfig::default());
            let stream_id = engine.open_stream_to(target).expect("打开 BIND 逻辑流");
            client
                .push_frames(&engine.take_outbound())
                .expect("推送 OPEN 帧");
            let (tx, rx) = mpsc::channel::<Frame>();
            let stop = Arc::new(AtomicBool::new(false));
            let pull_client = client.clone();
            let pull_stop = Arc::clone(&stop);
            let pull_handle = thread::spawn(move || {
                while !pull_stop.load(Ordering::SeqCst) {
                    let result = pull_client.pull_stream(MAX_PULL_WINDOW_MS, |frame| {
                        if pull_stop.load(Ordering::SeqCst) {
                            return false;
                        }
                        tx.send(frame).is_ok()
                    });
                    if result.is_err() || pull_stop.load(Ordering::SeqCst) {
                        break;
                    }
                }
            });
            Self {
                engine,
                client: client.clone(),
                rx,
                stop,
                stream_id,
                recv_buf: Vec::new(),
                pull_handle: Some(pull_handle),
                finished: false,
            }
        }

        fn push_outbound(&mut self) {
            let outbound = self.engine.take_outbound();
            if !outbound.is_empty() {
                self.client.push_frames(&outbound).expect("推送上行帧");
            }
        }

        fn ingest(&mut self, frame: Frame) {
            let events = self.engine.ingest(frame).expect("处理下行帧");
            for event in events {
                if let MuxEvent::Data { stream_id, bytes } = event
                    && stream_id == self.stream_id
                {
                    self.recv_buf.extend_from_slice(&bytes);
                }
            }
            let outbound = self.engine.take_outbound();
            if !outbound.is_empty() {
                self.client.push_frames(&outbound).expect("推送窗口更新");
            }
        }

        fn pump_once(&mut self, timeout: Duration) -> bool {
            match self.rx.recv_timeout(timeout) {
                Ok(frame) => {
                    self.ingest(frame);
                    true
                }
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    false
                }
            }
        }

        fn wait_bound(&mut self, timeout: Duration) -> SocketAddr {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some((tag, payload)) =
                    take_bind_record(&mut self.recv_buf).expect("解析 BIND 控制记录")
                {
                    assert_eq!(tag, 1, "首条控制记录应为绑定地址");
                    return parse_bind_addr(&payload).expect("绑定地址格式合法");
                }
                assert!(Instant::now() < deadline, "等待 BIND 绑定地址超时");
                self.pump_once(Duration::from_millis(50));
            }
        }

        fn next_peer(&mut self, timeout: Duration) -> (u32, SocketAddr) {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some((tag, payload)) =
                    take_bind_record(&mut self.recv_buf).expect("解析 BIND 控制记录")
                {
                    assert_eq!(tag, 2, "后续控制记录应为对端候选");
                    return parse_bind_peer(&payload).expect("对端候选载荷合法");
                }
                assert!(Instant::now() < deadline, "等待 BIND 对端候选超时");
                self.pump_once(Duration::from_millis(50));
            }
        }

        fn send_decision(&mut self, tag: u8, candidate_id: u32) {
            let outcome = self
                .engine
                .send_data(self.stream_id, &bind_decision(tag, candidate_id))
                .expect("发送候选决策");
            assert!(
                matches!(outcome, SendOutcome::Sent(9)),
                "候选决策应完整写入初始窗口"
            );
            self.push_outbound();
        }

        fn send_raw(&mut self, data: &[u8]) {
            let outcome = self
                .engine
                .send_data(self.stream_id, data)
                .expect("发送流数据");
            assert_eq!(outcome, SendOutcome::Sent(data.len()));
            self.push_outbound();
        }

        fn wait_data(&mut self, len: usize, timeout: Duration) -> Vec<u8> {
            let deadline = Instant::now() + timeout;
            loop {
                if self.recv_buf.len() >= len {
                    return self.recv_buf.drain(..len).collect();
                }
                assert!(Instant::now() < deadline, "等待对端数据超时");
                self.pump_once(Duration::from_millis(50));
            }
        }

        fn shutdown(&mut self) {
            if self.finished {
                return;
            }
            self.finished = true;
            let _ = self.engine.reset_stream(self.stream_id);
            let outbound = self.engine.take_outbound();
            if !outbound.is_empty() {
                let _ = self.client.push_frames(&outbound);
            }
            self.stop.store(true, Ordering::SeqCst);
            self.client.stop_pull();
            if let Some(handle) = self.pull_handle.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for RawBindSession {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn peer_closed(stream: &mut TcpStream, timeout: Duration) -> bool {
        let _ = stream.set_nonblocking(true);
        let deadline = Instant::now() + timeout;
        loop {
            let mut byte = [0u8; 1];
            match stream.read(&mut byte) {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return true,
            }
        }
    }

    fn peer_open(stream: &mut TcpStream) -> bool {
        let _ = stream.set_nonblocking(true);
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => false,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
            Err(_) => false,
            Ok(_) => true,
        }
    }

    fn blocking_peer(stream: &mut TcpStream) {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }

    struct FakeResolveServer {
        port: u16,
        hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl FakeResolveServer {
        fn start() -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_hits = Arc::clone(&hits);
            let thread_stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 512];
                            while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
                                match stream.read(&mut tmp) {
                                    Ok(0) | Err(_) => break,
                                    Ok(count) => buf.extend_from_slice(&tmp[..count]),
                                }
                            }
                            let request = String::from_utf8_lossy(&buf);
                            let first_line = request.lines().next().unwrap_or("");
                            let host = first_line
                                .split_whitespace()
                                .nth(1)
                                .and_then(|target| target.split("host=").nth(1))
                                .and_then(|rest| rest.split('&').next())
                                .unwrap_or("");
                            thread_hits.fetch_add(1, Ordering::SeqCst);
                            let body = match host {
                                "empty.test" => r#"{"ok":true,"ips":[]}"#,
                                "v6.test" => r#"{"ok":true,"ips":["127.0.0.1","::1"]}"#,
                                _ => r#"{"ok":true,"ips":["127.0.0.1","127.0.0.2"]}"#,
                            };
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self { port, hits, stop }
        }

        fn endpoint(&self) -> String {
            format!("http://127.0.0.1:{}/shell.php", self.port)
        }
    }

    impl Drop for FakeResolveServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn open_udp_association(socks_port: u16) -> (TcpStream, SocketAddr) {
        let mut control = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        control
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut control, None).unwrap();
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "UDP ASSOCIATE 应成功");
        assert_eq!(reply[3], 0x01);
        let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
        (control, relay)
    }

    fn udp_ipv4_packet(port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8, 0u8, 0u8, 0x01, 127, 0, 0, 1];
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn udp_exchange(client: &UdpSocket, relay: SocketAddr, port: u16, payload: &[u8]) {
        let packet = udp_ipv4_packet(port, payload);
        client.send_to(&packet, relay).unwrap();
        let mut buf = [0u8; 1024];
        let (count, source) = client.recv_from(&mut buf).unwrap();
        assert_eq!(source, relay);
        assert_eq!(&buf[..4], &[0, 0, 0, 0x01]);
        assert_eq!(&buf[4..8], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([buf[8], buf[9]]), port);
        assert_eq!(&buf[10..count], payload);
    }

    #[test]
    fn forbidden_targets_and_cidr_guard_are_enforced() {
        assert!(is_forbidden_target("169.254.169.254"));
        assert!(is_forbidden_target("169.254.1.2"));
        assert!(is_forbidden_target("metadata.google.internal"));
        assert!(is_forbidden_target("METADATA.GOOGLE.INTERNAL."));
        assert!(is_forbidden_target("fd00:ec2::254"));
        assert!(is_forbidden_target("[fe80::1]"));
        assert!(!is_forbidden_target("127.0.0.1"));
        assert!(!is_forbidden_target("10.0.0.5"));

        let guard =
            TargetGuard::new(&["10.0.0.0/8".to_string()], &["10.1.0.0/16".to_string()]).unwrap();
        assert!(guard.check("10.2.3.4").is_ok());
        assert!(guard.check("10.1.2.3").is_err(), "命中黑名单应拒绝");
        assert!(guard.check("192.168.1.1").is_err(), "不在白名单应拒绝");
        assert!(
            guard.check("example.com").is_err(),
            "配置 CIDR 列表时域名应拒绝"
        );
        assert!(
            guard.check("169.254.169.254").is_err(),
            "元数据地址优先拦截"
        );
        assert!(TargetGuard::new(&["not-a-cidr".to_string()], &[]).is_err());
        assert!(is_loopback_bind("127.0.0.1:1080"));
        assert!(is_loopback_bind("[::1]:0"));
        assert!(is_loopback_bind("localhost:0"));
        assert!(!is_loopback_bind("0.0.0.0:1080"));
        assert!(!is_loopback_bind("192.168.1.10:1080"));
        assert_eq!(target_address("127.0.0.1", 80), "127.0.0.1:80");
        assert_eq!(target_address("::1", 443), "[::1]:443");

        // 域名解析后 IP 策略复检
        let ip: Ipv4Addr = "10.2.3.4".parse().unwrap();
        let mixed = [
            "10.2.3.4".parse::<IpAddr>().unwrap(),
            "192.168.1.1".parse::<IpAddr>().unwrap(),
        ];
        let denied = ["10.1.2.3".parse::<IpAddr>().unwrap()];
        let metadata = ["169.254.169.254".parse::<IpAddr>().unwrap()];
        assert_eq!(
            check_resolved_ips(
                &guard,
                "ok.example",
                &[IpAddr::V4(ip)],
                DnsPrefer::Any,
                None
            )
            .unwrap(),
            "10.2.3.4"
        );
        assert!(check_resolved_ips(&guard, "mixed.example", &mixed, DnsPrefer::Any, None).is_err());
        assert!(check_resolved_ips(&guard, "deny.example", &denied, DnsPrefer::Any, None).is_err());
        assert!(
            check_resolved_ips(
                &TargetGuard::default(),
                "meta.example",
                &metadata,
                DnsPrefer::Any,
                None
            )
            .is_err()
        );
        assert!(check_resolved_ips(&guard, "empty.example", &[], DnsPrefer::Any, None).is_err());

        // 解析策略：优先族 / 多 IP 轮询 / 优选族为空时回退
        let unrestricted = TargetGuard::default();
        let v4a: IpAddr = "127.0.0.1".parse().unwrap();
        let v4b: IpAddr = "127.0.0.2".parse().unwrap();
        let v6a: IpAddr = "::1".parse().unwrap();
        let v6b: IpAddr = "::2".parse().unwrap();
        let all = [v4a, v6a, v4b, v6b];
        assert_eq!(
            check_resolved_ips(&unrestricted, "all.example", &all, DnsPrefer::Any, None).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            check_resolved_ips(&unrestricted, "all.example", &all, DnsPrefer::Any, Some(2))
                .unwrap(),
            "127.0.0.2"
        );
        assert_eq!(
            check_resolved_ips(&unrestricted, "all.example", &all, DnsPrefer::Ipv4, Some(1))
                .unwrap(),
            "127.0.0.2"
        );
        assert_eq!(
            check_resolved_ips(&unrestricted, "all.example", &all, DnsPrefer::Ipv6, None).unwrap(),
            "::1"
        );
        assert_eq!(
            check_resolved_ips(&unrestricted, "all.example", &all, DnsPrefer::Ipv6, Some(1))
                .unwrap(),
            "::2"
        );
        assert_eq!(
            check_resolved_ips(
                &unrestricted,
                "v4only.example",
                &[v4a, v4b],
                DnsPrefer::Ipv6,
                None
            )
            .unwrap(),
            "127.0.0.1",
            "无 IPv6 时应回退 IPv4"
        );
        let policy_error = check_resolved_ips(
            &TargetGuard::new(&["127.0.0.0/8".into()], &[]).unwrap(),
            "mixed.example",
            &[v4a, v6a],
            DnsPrefer::Ipv6,
            None,
        )
        .unwrap_err();
        assert!(
            policy_error.contains("::1") && policy_error.contains("白名单"),
            "任一解析 IP 未通过策略复检即拒绝（即使不是最终选中的族）：{policy_error}"
        );
        assert_eq!(DnsPrefer::parse(" any ").unwrap(), DnsPrefer::Any);
        assert_eq!(DnsPrefer::parse("IPv4").unwrap(), DnsPrefer::Ipv4);
        assert_eq!(DnsPrefer::parse("ipv6").unwrap(), DnsPrefer::Ipv6);
        assert!(DnsPrefer::parse("ipv5").is_err());
    }

    #[test]
    fn socks5_auth_and_udp_associate_through_real_php_carrier() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-socks5-udp-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        assert!(deployed.persistent, "UDP 需要常驻 PHP 端点");
        let tcp_echo = StreamEcho::start();
        let udp_echo = UdpEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_udp".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                denied_cidrs: Vec::new(),
                username: Some("alice".into()),
                password: Some("s3cret!".into()),
                bind_host: "127.0.0.1".into(),
                ..Socks5Options::default()
            },
        )
        .expect("启动带认证的 SOCKS5");
        let socks_port = socks.port();

        // 1) 未提供认证 / 密码错误 → 握手失败
        {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let error = crate::proxy_chain::socks5_greet(&mut stream, None).unwrap_err();
            assert!(
                error.contains("认证") || error.contains("不接受"),
                "{error}"
            );
        }
        {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let bad = ("alice".to_string(), "wrong".to_string());
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&bad)).unwrap_err();
            assert!(error.contains("密码") || error.contains("认证"), "{error}");
        }

        // 2) 正确认证后 CONNECT 仍可用
        {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let good = ("alice".to_string(), "s3cret!".to_string());
            crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap();
            // 通过域名目标触发「目标侧解析 + IP 策略复检 + 固定 IP 连接」
            crate::proxy_chain::socks5_connect(&mut stream, "localhost", tcp_echo.port())
                .expect("认证后经域名解析 CONNECT 应成功");
            stream.write_all(b"tcp-auth-ok").unwrap();
            let mut echoed = [0u8; 11];
            stream.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"tcp-auth-ok");
        }

        // 3) 认证 + UDP ASSOCIATE：同一关联发两枚数据报并收回显；元数据目标被丢弃
        let mut control = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        control
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let good = ("alice".to_string(), "s3cret!".to_string());
        crate::proxy_chain::socks5_greet(&mut control, Some(&good)).unwrap();
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "UDP ASSOCIATE 应成功");
        assert_eq!(reply[3], 0x01);
        let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));

        let client_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let build_packet = |host: [u8; 4], port: u16, payload: &[u8]| -> Vec<u8> {
            let mut packet = vec![0u8, 0u8, 0u8, 0x01];
            packet.extend_from_slice(&host);
            packet.extend_from_slice(&port.to_be_bytes());
            packet.extend_from_slice(payload);
            packet
        };
        let mut recv_buf = [0u8; 1024];
        // 第一枚走域名（ATYP=3 localhost）：目标侧解析为 127.0.0.1 并通过 CIDR 复检，
        // 响应头保留原始目标域名；第二枚走 IP 字面量。
        {
            let host = b"localhost";
            let mut packet = vec![0u8, 0u8, 0u8, 0x03, host.len() as u8];
            packet.extend_from_slice(host);
            packet.extend_from_slice(&udp_echo.port().to_be_bytes());
            packet.extend_from_slice(b"udp-domain");
            client_udp.send_to(&packet, relay).unwrap();
            let (count, source) = client_udp.recv_from(&mut recv_buf).unwrap();
            assert_eq!(source, relay);
            assert_eq!(&recv_buf[..4], &[0, 0, 0, 0x03]);
            assert_eq!(recv_buf[4] as usize, host.len());
            assert_eq!(&recv_buf[5..5 + host.len()], host);
            let port_offset = 5 + host.len();
            assert_eq!(
                u16::from_be_bytes([recv_buf[port_offset], recv_buf[port_offset + 1]]),
                udp_echo.port()
            );
            assert_eq!(&recv_buf[port_offset + 2..count], b"udp-domain");
        }
        for payload in [b"udp-one".as_slice(), b"udp-two-longer".as_slice()] {
            let packet = build_packet([127, 0, 0, 1], udp_echo.port(), payload);
            client_udp.send_to(&packet, relay).unwrap();
            let (count, source) = client_udp.recv_from(&mut recv_buf).unwrap();
            assert_eq!(source, relay);
            assert_eq!(&recv_buf[..4], &[0, 0, 0, 1]);
            assert_eq!(&recv_buf[4..8], &[127, 0, 0, 1]);
            assert_eq!(
                u16::from_be_bytes([recv_buf[8], recv_buf[9]]),
                udp_echo.port()
            );
            assert_eq!(&recv_buf[10..count], payload);
        }
        // 元数据地址被确定性拦截：不应收到回包
        let blocked = build_packet([169, 254, 169, 254], 80, b"meta");
        client_udp.send_to(&blocked, relay).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        assert!(
            client_udp.recv_from(&mut recv_buf).is_err(),
            "元数据 UDP 目标必须被丢弃"
        );
        drop(control);
        drop(client_udp);
        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_auth_failures_are_rate_limited_and_audited() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-socks5-rate-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");

        let alerts: Arc<Mutex<Vec<SocksAuditAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_alerts = Arc::clone(&alerts);
        let sink: SocksAuditSink = Arc::new(move |alert| {
            sink_alerts.lock().unwrap().push(alert);
        });
        let socks = Socks5TunnelServer::start_with_audit(
            "tun_socks_rate".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                denied_cidrs: Vec::new(),
                username: Some("alice".into()),
                password: Some("s3cret!".into()),
                bind_host: "127.0.0.1".into(),
                auth_max_failures: 3,
                auth_window_secs: 60,
                auth_lockout_secs: 1,
                auth_username_max_failures: 5,
                auth_backoff_base_ms: 0,
                auth_global_max_failures: 0,
                ..Socks5Options::default()
            },
            Some(sink),
        )
        .expect("启动带限速的 SOCKS5");
        let socks_port = socks.port();
        let bad = ("alice".to_string(), "wrong".to_string());
        for _ in 0..3 {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&bad)).unwrap_err();
            assert!(error.contains("密码") || error.contains("认证"), "{error}");
        }
        let wait_for_alerts = |min: usize| {
            for _ in 0..100 {
                if alerts.lock().unwrap().len() >= min {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!(
                "等待审计告警超时（当前 {} 条）",
                alerts.lock().unwrap().len()
            );
        };
        wait_for_alerts(4);
        {
            let got = alerts.lock().unwrap();
            let failed: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthFailed)
                .collect();
            assert_eq!(failed.len(), 3);
            assert_eq!(
                failed
                    .iter()
                    .map(|alert| alert.attempts)
                    .collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            assert!(failed.iter().all(|alert| alert.max_attempts == 3));
            assert!(
                failed
                    .iter()
                    .all(|alert| !alert.message.contains("wrong")
                        && !alert.message.contains("s3cret!")),
                "审计告警不得包含密码原文"
            );
            let lockouts: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthLockout)
                .collect();
            assert_eq!(lockouts.len(), 1);
            assert_eq!(lockouts[0].attempts, 3);
            assert_eq!(lockouts[0].lockout_secs, 1);
            assert_eq!(lockouts[0].tunnel_id, "tun_socks_rate");
        }

        // 锁定期间：即使凭据正确也直接断开，且不重复写审计
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap_err();
            assert!(!error.is_empty());
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(alerts.lock().unwrap().len(), 4, "锁定期间的拒绝不应刷审计");

        // 锁定过期后正确凭据可恢复；成功后失败计数清零
        std::thread::sleep(Duration::from_millis(1100));
        let echo = StreamEcho::start();
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap();
            crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
            stream.write_all(b"ok").unwrap();
            let mut echoed = [0u8; 2];
            stream.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"ok");
        }
        {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let _ = crate::proxy_chain::socks5_greet(&mut stream, Some(&bad));
        }
        wait_for_alerts(5);
        let last = alerts.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last.kind, SocksAuditKind::AuthFailed);
        assert_eq!(last.attempts, 1, "成功认证后失败计数应清零");

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_bind_accepts_inbound_peer_through_real_php_carrier() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-socks5-bind-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        assert!(deployed.persistent, "BIND 需要常驻 PHP 端点");
        let socks = Socks5TunnelServer::start(
            "tun_socks_bind".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                denied_cidrs: Vec::new(),
                username: None,
                password: None,
                bind_host: "127.0.0.1".into(),
                bind_allowed_cidrs: vec!["127.0.0.0/8".into()],
                bind_port_min: Some(1),
                bind_port_max: Some(65535),
                bind_idle_timeout_secs: 2,
                ..Socks5Options::default()
            },
        )
        .expect("启动 SOCKS5");
        let socks_port = socks.port();

        // 1) 通配期望对端：BIND → 首应答给出目标侧监听地址 → 对端连入 → 第二应答 + 双向数据
        let mut ctrl = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        ctrl.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut ctrl, None).unwrap();
        ctrl.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut first = [0u8; 10];
        ctrl.read_exact(&mut first).unwrap();
        assert_eq!(first[0], 0x05);
        assert_eq!(first[1], 0x00, "BIND 首应答应成功并返回监听地址");
        assert_eq!(first[3], 0x01);
        assert_eq!(&first[4..8], &[127, 0, 0, 1]);
        let bound_port = u16::from_be_bytes([first[8], first[9]]);
        assert_ne!(bound_port, 0);

        let (ready_tx, ready_rx) = mpsc::channel();
        let peer_handle = std::thread::spawn(move || {
            let mut peer = TcpStream::connect(("127.0.0.1", bound_port))
                .expect("对端连接目标侧 BIND 监听端口");
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            peer.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            ready_tx.send(()).unwrap();
            let mut request = [0u8; 11];
            peer.read_exact(&mut request)
                .expect("对端读取 SOCKS 客户端数据");
            assert_eq!(&request, b"from-client");
            peer.write_all(b"from-peer").unwrap();
            let mut end = [0u8; 1];
            let _ = peer.read(&mut end);
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut second = [0u8; 10];
        ctrl.read_exact(&mut second).unwrap();
        assert_eq!(second[0], 0x05);
        assert_eq!(second[1], 0x00, "对端连入后第二应答应成功");
        assert_eq!(second[3], 0x01);
        assert_ne!(u16::from_be_bytes([second[8], second[9]]), 0);

        ctrl.write_all(b"from-client").unwrap();
        let mut from_peer = [0u8; 9];
        ctrl.read_exact(&mut from_peer).unwrap();
        assert_eq!(&from_peer, b"from-peer");
        // 空闲超时（bindIdleTimeoutSecs=2）：无流量后关闭 SOCKS 连接与对端
        std::thread::sleep(Duration::from_millis(2300));
        let mut idle_end = [0u8; 1];
        let idle_read = ctrl.read(&mut idle_end);
        assert!(
            matches!(idle_read, Ok(0) | Err(_)),
            "BIND 桥接空闲超时应关闭连接：{idle_read:?}"
        );
        peer_handle.join().unwrap();

        // 2) 指定期望对端不匹配：对端连入后第二应答必须失败（rep=0x02）
        let mut ctrl2 = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        ctrl2
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        ctrl2
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut ctrl2, None).unwrap();
        // 期望对端 192.0.2.1:12345（TEST-NET-1），实际连入为 127.0.0.1
        ctrl2
            .write_all(&[0x05, 0x02, 0x00, 0x01, 192, 0, 2, 1, 0x30, 0x39])
            .unwrap();
        let mut first2 = [0u8; 10];
        ctrl2.read_exact(&mut first2).unwrap();
        assert_eq!(first2[1], 0x00);
        let bound_port2 = u16::from_be_bytes([first2[8], first2[9]]);
        let peer2 = std::thread::spawn(move || {
            let _ = TcpStream::connect(("127.0.0.1", bound_port2));
            std::thread::sleep(Duration::from_millis(300));
        });
        let mut second2 = [0u8; 10];
        ctrl2.read_exact(&mut second2).unwrap();
        assert_eq!(second2[0], 0x05);
        assert_eq!(second2[1], 0x02, "期望对端不匹配应拒绝");
        peer2.join().unwrap();

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn auth_limiter_separates_ip_and_username_and_unlocks() {
        let limiter = AuthLimiter::new(3, 2, 60, 30, 0, 0, 0);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let first = limiter.record_failure(ip, Some("alice"));
        assert_eq!((first.ip_attempts, first.username_attempts), (1, 1));
        assert!(!first.ip_locked && !first.username_locked);
        let second = limiter.record_failure(ip, Some("alice"));
        assert_eq!((second.ip_attempts, second.username_attempts), (2, 2));
        assert!(second.username_locked);
        assert!(!second.ip_locked);
        assert!(limiter.locked_for_username("alice").is_some());
        assert!(limiter.locked_for_username("bob").is_none());
        assert!(limiter.locked_for_ip(ip).is_none());
        let summary = limiter.locked_summary();
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].scope, "username");
        assert_eq!(summary[0].target, "alice");
        assert_eq!(summary[0].remaining_secs, 30);

        // 仅解锁用户名维度不影响 IP 维度计数
        let counts = limiter.unlock(None, Some("alice"));
        assert_eq!(
            counts,
            AuthUnlockCounts {
                ips: 0,
                usernames: 1,
                global: false
            }
        );
        assert!(limiter.locked_for_username("alice").is_none());
        assert!(limiter.locked_summary().is_empty());

        // IP 维度继续累计并在第 3 次锁定
        let third = limiter.record_failure(ip, Some("alice"));
        assert_eq!(third.ip_attempts, 3);
        assert!(third.ip_locked);
        assert!(limiter.locked_for_ip(ip).is_some());
        assert_eq!(limiter.locked_summary()[0].scope, "ip");

        // 不指定过滤条件 = 全部解锁
        let all = limiter.unlock(None, None);
        assert_eq!(all.ips, 1);
        assert!(all.usernames >= 1);
        assert!(limiter.locked_for_ip(ip).is_none());
        assert!(limiter.locked_summary().is_empty());

        // 成功认证清零该 IP 与该用户名的失败计数
        let _ = limiter.record_failure(ip, Some("carol"));
        let locked = limiter.record_failure(ip, Some("carol"));
        assert!(locked.username_locked);
        limiter.record_success(ip, Some("carol"));
        assert!(limiter.locked_for_username("carol").is_none());
        assert!(limiter.locked_for_ip(ip).is_none());
    }

    #[test]
    fn auth_limiter_progressive_backoff_and_global_threshold() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();

        // 渐进退避：base=100ms、max=250ms；IP/用户名维度取较大值，成功认证清零。
        let limiter = AuthLimiter::new(10, 10, 60, 30, 100, 250, 0);
        assert_eq!(limiter.backoff_delay(Some(ip), None), Duration::ZERO);
        let _ = limiter.record_failure(ip, Some("alice"));
        assert_eq!(
            limiter.backoff_delay(Some(ip), None),
            Duration::from_millis(100)
        );
        assert_eq!(
            limiter.backoff_delay(None, Some("alice")),
            Duration::from_millis(100)
        );
        let _ = limiter.record_failure(ip, Some("alice"));
        assert_eq!(
            limiter.backoff_delay(Some(ip), None),
            Duration::from_millis(200)
        );
        let _ = limiter.record_failure(ip, Some("alice"));
        assert_eq!(
            limiter.backoff_delay(Some(ip), None),
            Duration::from_millis(250),
            "退避延迟应封顶于 max"
        );
        limiter.record_success(ip, Some("alice"));
        assert_eq!(
            limiter.backoff_delay(Some(ip), Some("alice")),
            Duration::ZERO,
            "认证成功后退避计数清零"
        );

        // 全局阈值：不同 IP/用户名累计达到阈值触发全局锁定，出现在锁清单，仅全部解锁可清除。
        let limiter = AuthLimiter::new(10, 10, 60, 30, 0, 0, 3);
        let first = limiter.record_failure(ip, Some("u1"));
        assert_eq!(
            (first.global_attempts, first.global_max, first.global_locked),
            (1, 3, false)
        );
        let second = limiter.record_failure(other, Some("u2"));
        assert_eq!((second.global_attempts, second.global_locked), (2, false));
        let third = limiter.record_failure("127.0.0.3".parse().unwrap(), Some("u3"));
        assert_eq!(
            (third.global_attempts, third.global_max, third.global_locked),
            (3, 3, true)
        );
        assert!(limiter.globally_locked().is_some());
        let locks = limiter.locked_summary();
        assert!(
            locks
                .iter()
                .any(|lock| lock.scope == "global" && lock.target == "*")
        );
        assert_eq!(locks[0].scope, "global");
        let partial = limiter.unlock(Some(ip), None);
        assert!(!partial.global);
        assert!(limiter.globally_locked().is_some());
        let all = limiter.unlock(None, None);
        assert!(all.global);
        assert!(limiter.globally_locked().is_none());
        assert!(limiter.locked_summary().is_empty());
    }

    #[test]
    fn socks5_username_rate_limit_and_manual_unlock() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-socks5-userrate-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");

        let alerts: Arc<Mutex<Vec<SocksAuditAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_alerts = Arc::clone(&alerts);
        let sink: SocksAuditSink = Arc::new(move |alert| {
            sink_alerts.lock().unwrap().push(alert);
        });
        let socks = Socks5TunnelServer::start_with_audit(
            "tun_socks_userrate".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                denied_cidrs: Vec::new(),
                username: Some("alice".into()),
                password: Some("s3cret!".into()),
                bind_host: "127.0.0.1".into(),
                // IP 阈值设高，单独验证用户名维度（2 次即锁定）
                auth_max_failures: 10,
                auth_window_secs: 60,
                auth_lockout_secs: 30,
                auth_username_max_failures: 2,
                auth_backoff_base_ms: 0,
                auth_global_max_failures: 0,
                ..Socks5Options::default()
            },
            Some(sink),
        )
        .expect("启动带用户名限速的 SOCKS5");
        let socks_port = socks.port();
        let bad = ("alice".to_string(), "wrong".to_string());
        for _ in 0..2 {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let _ = crate::proxy_chain::socks5_greet(&mut stream, Some(&bad));
        }
        let wait_for_alerts = |min: usize| {
            for _ in 0..100 {
                if alerts.lock().unwrap().len() >= min {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!(
                "等待审计告警超时（当前 {} 条）",
                alerts.lock().unwrap().len()
            );
        };
        wait_for_alerts(3);
        {
            let got = alerts.lock().unwrap();
            let failed: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthFailed)
                .collect();
            assert_eq!(failed.len(), 2);
            assert_eq!(failed[0].username.as_deref(), Some("alice"));
            let lockouts: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthLockout)
                .collect();
            assert_eq!(lockouts.len(), 1);
            assert_eq!(lockouts[0].scope, SocksAuditScope::Username);
            assert_eq!(lockouts[0].username.as_deref(), Some("alice"));
            assert_eq!(lockouts[0].attempts, 2);
            assert_eq!(lockouts[0].max_attempts, 2);
        }
        let locks = socks.auth_locks();
        assert_eq!(locks.len(), 1);
        assert_eq!(locks[0].scope, "username");
        assert_eq!(locks[0].target, "alice");
        assert!(locks[0].remaining_secs >= 29);

        // 用户名锁定期内，即使密码正确也拒绝，且不新增审计告警
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap_err();
            assert!(error.contains("密码") || error.contains("认证"), "{error}");
        }
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(alerts.lock().unwrap().len(), 3, "锁定尝试不应刷审计");

        // 手工解锁用户名维度 → 同一 IP 上正确凭据恢复可用
        let counts = socks.unlock_auth(None, Some("alice"));
        assert_eq!(counts.usernames, 1);
        assert_eq!(counts.ips, 0);
        assert!(socks.auth_locks().is_empty());
        let echo = StreamEcho::start();
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap();
            crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
            stream.write_all(b"unlocked").unwrap();
            let mut echoed = [0u8; 8];
            stream.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"unlocked");
        }
        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn bind_peer_policy_enforces_cidr_and_port_ranges() {
        let policy = BindPeerPolicy::new(
            &["127.0.0.0/8".into()],
            &["127.0.0.2/32".into()],
            Some(1024),
            Some(65535),
        )
        .unwrap();
        assert!(policy.check("127.0.0.1:2000".parse().unwrap()).is_ok());
        assert!(policy.check("127.0.0.2:2000".parse().unwrap()).is_err());
        assert!(policy.check("10.0.0.1:2000".parse().unwrap()).is_err());
        assert!(policy.check("127.0.0.1:80".parse().unwrap()).is_err());
        assert!(policy.check("127.0.0.1:65535".parse().unwrap()).is_ok());

        let min_only = BindPeerPolicy::new(&[], &[], Some(2000), None).unwrap();
        assert!(min_only.check("192.0.2.1:1999".parse().unwrap()).is_err());
        assert!(min_only.check("192.0.2.1:2000".parse().unwrap()).is_ok());
        let max_only = BindPeerPolicy::new(&[], &[], None, Some(3000)).unwrap();
        assert!(max_only.check("192.0.2.1:3000".parse().unwrap()).is_ok());
        assert!(max_only.check("192.0.2.1:3001".parse().unwrap()).is_err());
        let any = BindPeerPolicy::default();
        assert!(any.check("192.0.2.1:1".parse().unwrap()).is_ok());

        assert!(BindPeerPolicy::new(&["bad-cidr".into()], &[], None, None).is_err());
        assert!(BindPeerPolicy::new(&[], &[], Some(0), None).is_err());
        assert!(BindPeerPolicy::new(&[], &[], None, Some(0)).is_err());
        assert!(BindPeerPolicy::new(&[], &[], Some(2000), Some(1000)).is_err());
    }

    #[test]
    fn socks5_bind_peer_policy_rejects_disallowed_peer() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-socks5-bind-deny-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        let socks = Socks5TunnelServer::start(
            "tun_socks_bind_deny".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: Vec::new(),
                denied_cidrs: Vec::new(),
                username: None,
                password: None,
                bind_host: "127.0.0.1".into(),
                // 只允许 10.0.0.0/8 对端，实际连入为 127.0.0.1 → 应逐个拒绝
                bind_allowed_cidrs: vec!["10.0.0.0/8".into()],
                bind_idle_timeout_secs: 1,
                bind_max_pending_peers: 2,
                ..Socks5Options::default()
            },
        )
        .expect("启动 SOCKS5");
        let mut ctrl = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        ctrl.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut ctrl, None).unwrap();
        ctrl.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut first = [0u8; 10];
        ctrl.read_exact(&mut first).unwrap();
        assert_eq!(first[1], 0x00);
        let bound_port = u16::from_be_bytes([first[8], first[9]]);

        // 两个不符合白名单的入站对端并发连入：同时进入并发候选队列（上限 2），
        // 客户端逐个检出并带候选 id 拒绝，每个都被关闭且监听器保持打开。
        let barrier = Arc::new(Barrier::new(2));
        let peers: Vec<_> = (0..2)
            .map(|attempt| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let mut stream = TcpStream::connect(("127.0.0.1", bound_port))
                        .expect("对端连接目标侧 BIND 监听端口");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    barrier.wait();
                    let mut end = [0u8; 1];
                    let closed = matches!(stream.read(&mut end), Ok(0) | Err(_));
                    (attempt, closed)
                })
            })
            .collect();
        for peer in peers {
            let (attempt, closed) = peer.join().unwrap();
            assert!(
                closed,
                "第 {} 个不符合 BIND 策略的对端应被关闭",
                attempt + 1
            );
        }

        // 无合格对端且静默超过 bindIdleTimeoutSecs=1 → 第二应答超时失败 rep=0x04
        let mut second = [0u8; 10];
        ctrl.read_exact(&mut second).unwrap();
        assert_eq!(second[0], 0x05);
        assert_eq!(second[1], 0x04, "无合格对端时 BIND 空闲超时应回 rep=0x04");
        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn bind_request_policy_override_only_tightens_server_policy() {
        assert!(serde_json::from_str::<BindPolicyOverride>(r#"{"unknown":1}"#).is_err());
        let server = BindPeerPolicy::new(
            &["127.0.0.0/8".into()],
            &["127.0.0.2/32".into()],
            Some(1000),
            Some(65535),
        )
        .unwrap();
        let server_idle = Some(Duration::from_secs(120));
        let server_candidate = Some(Duration::from_secs(30));

        let plain = merge_bind_policy(&server, server_idle, "127.0.0.1", 8, server_candidate, None)
            .unwrap();
        assert_eq!(plain.bind_host, "127.0.0.1");
        assert_eq!(plain.max_pending_peers, 8);
        assert_eq!(plain.candidate_timeout, Some(Duration::from_secs(30)));
        assert!(
            plain
                .peer_policy
                .check("127.0.0.1:2000".parse().unwrap())
                .is_ok()
        );
        assert!(
            plain
                .peer_policy
                .check("10.0.0.1:2000".parse().unwrap())
                .is_err()
        );

        let narrow: BindPolicyOverride = serde_json::from_str(
            r#"{"allowedCidrs":["127.0.0.1/32"],"portMin":2000,"portMax":3000,"idleTimeoutSecs":2,"maxPendingPeers":3,"candidateTimeoutSecs":5}"#,
        )
        .unwrap();
        let effective = merge_bind_policy(
            &server,
            server_idle,
            "127.0.0.1",
            8,
            server_candidate,
            Some(&narrow),
        )
        .unwrap();
        assert_eq!(effective.idle_timeout, Some(Duration::from_secs(2)));
        assert_eq!(effective.max_pending_peers, 3);
        assert_eq!(effective.candidate_timeout, Some(Duration::from_secs(5)));
        assert!(
            effective
                .peer_policy
                .check("127.0.0.1:2500".parse().unwrap())
                .is_ok()
        );
        assert!(
            effective
                .peer_policy
                .check("127.0.0.1:1999".parse().unwrap())
                .is_err()
        );
        assert!(
            effective
                .peer_policy
                .check("127.0.0.1:3001".parse().unwrap())
                .is_err()
        );
        assert!(
            effective
                .peer_policy
                .check("127.0.0.2:2500".parse().unwrap())
                .is_err()
        );

        // 请求 idleTimeoutSecs=0 不能关闭服务器已设置的超时
        let idle_off: BindPolicyOverride =
            serde_json::from_str(r#"{"idleTimeoutSecs":0}"#).unwrap();
        let same_idle = merge_bind_policy(
            &server,
            server_idle,
            "127.0.0.1",
            8,
            server_candidate,
            Some(&idle_off),
        )
        .unwrap();
        assert_eq!(same_idle.idle_timeout, Some(Duration::from_secs(120)));
        let open_server = BindPeerPolicy::default();
        let idle_on: BindPolicyOverride = serde_json::from_str(r#"{"idleTimeoutSecs":3}"#).unwrap();
        let with_idle =
            merge_bind_policy(&open_server, None, "127.0.0.1", 8, None, Some(&idle_on)).unwrap();
        assert_eq!(with_idle.idle_timeout, Some(Duration::from_secs(3)));

        // 白名单交集为空 → 拒绝所有对端；请求不能清除服务器白名单
        let disjoint: BindPolicyOverride =
            serde_json::from_str(r#"{"allowedCidrs":["10.0.0.0/8"]}"#).unwrap();
        let denied = merge_bind_policy(
            &server,
            server_idle,
            "127.0.0.1",
            8,
            server_candidate,
            Some(&disjoint),
        )
        .unwrap();
        assert!(
            denied
                .peer_policy
                .check("127.0.0.1:2000".parse().unwrap())
                .is_err()
        );
        assert!(
            denied
                .peer_policy
                .check("10.1.2.3:2000".parse().unwrap())
                .is_err()
        );
        let empty: BindPolicyOverride = serde_json::from_str(r#"{"allowedCidrs":[]}"#).unwrap();
        let inherited = merge_bind_policy(
            &server,
            server_idle,
            "127.0.0.1",
            8,
            server_candidate,
            Some(&empty),
        )
        .unwrap();
        assert!(
            inherited
                .peer_policy
                .check("127.0.0.1:2000".parse().unwrap())
                .is_ok()
        );
        // 服务器无白名单时请求白名单生效
        let request_only =
            merge_bind_policy(&open_server, None, "127.0.0.1", 8, None, Some(&narrow)).unwrap();
        assert!(
            request_only
                .peer_policy
                .check("127.0.0.1:2500".parse().unwrap())
                .is_ok()
        );
        assert!(
            request_only
                .peer_policy
                .check("10.0.0.1:2500".parse().unwrap())
                .is_err()
        );

        // 黑名单并集
        let deny_add: BindPolicyOverride =
            serde_json::from_str(r#"{"deniedCidrs":["127.0.0.1/32"]}"#).unwrap();
        let denied_peer = merge_bind_policy(
            &server,
            server_idle,
            "127.0.0.1",
            8,
            server_candidate,
            Some(&deny_add),
        )
        .unwrap();
        assert!(
            denied_peer
                .peer_policy
                .check("127.0.0.1:2000".parse().unwrap())
                .is_err()
        );
        assert!(
            denied_peer
                .peer_policy
                .check("127.0.0.3:2000".parse().unwrap())
                .is_ok()
        );

        // bindHost：回环服务器不允许放宽为非回环；非法/端口逆序拒绝
        let external: BindPolicyOverride =
            serde_json::from_str(r#"{"bindHost":"0.0.0.0"}"#).unwrap();
        assert!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&external)
            )
            .is_err()
        );
        let loopback: BindPolicyOverride =
            serde_json::from_str(r#"{"bindHost":"127.0.0.2"}"#).unwrap();
        assert_eq!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&loopback)
            )
            .unwrap()
            .bind_host,
            "127.0.0.2"
        );
        let bad_port: BindPolicyOverride =
            serde_json::from_str(r#"{"portMin":3000,"portMax":2000}"#).unwrap();
        assert!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&bad_port)
            )
            .is_err()
        );
        let bad_cidr: BindPolicyOverride =
            serde_json::from_str(r#"{"allowedCidrs":["oops"]}"#).unwrap();
        assert!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&bad_cidr)
            )
            .is_err()
        );

        // maxPendingPeers：请求只能收紧队列上限，非法值直接拒绝
        let wider: BindPolicyOverride = serde_json::from_str(r#"{"maxPendingPeers":16}"#).unwrap();
        assert_eq!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&wider)
            )
            .unwrap()
            .max_pending_peers,
            8
        );
        let tighter: BindPolicyOverride = serde_json::from_str(r#"{"maxPendingPeers":2}"#).unwrap();
        assert_eq!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&tighter)
            )
            .unwrap()
            .max_pending_peers,
            2
        );
        let zero_queue: BindPolicyOverride =
            serde_json::from_str(r#"{"maxPendingPeers":0}"#).unwrap();
        assert!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&zero_queue)
            )
            .is_err()
        );
        let too_many: BindPolicyOverride =
            serde_json::from_str(r#"{"maxPendingPeers":65}"#).unwrap();
        assert!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&too_many)
            )
            .is_err()
        );

        // candidateTimeoutSecs：只收紧不放宽，0 不能关闭服务器超时；服务器未设置时可请求开启
        let cand_longer: BindPolicyOverride =
            serde_json::from_str(r#"{"candidateTimeoutSecs":60}"#).unwrap();
        assert_eq!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&cand_longer)
            )
            .unwrap()
            .candidate_timeout,
            Some(Duration::from_secs(30))
        );
        let cand_zero: BindPolicyOverride =
            serde_json::from_str(r#"{"candidateTimeoutSecs":0}"#).unwrap();
        assert_eq!(
            merge_bind_policy(
                &server,
                server_idle,
                "127.0.0.1",
                8,
                server_candidate,
                Some(&cand_zero)
            )
            .unwrap()
            .candidate_timeout,
            Some(Duration::from_secs(30))
        );
        let cand_short: BindPolicyOverride =
            serde_json::from_str(r#"{"candidateTimeoutSecs":5}"#).unwrap();
        assert_eq!(
            merge_bind_policy(&open_server, None, "127.0.0.1", 8, None, Some(&cand_short))
                .unwrap()
                .candidate_timeout,
            Some(Duration::from_secs(5))
        );
        let cand_none: BindPolicyOverride =
            serde_json::from_str(r#"{"candidateTimeoutSecs":0}"#).unwrap();
        assert_eq!(
            merge_bind_policy(&open_server, None, "127.0.0.1", 8, None, Some(&cand_none))
                .unwrap()
                .candidate_timeout,
            None
        );
    }

    #[test]
    fn bind_peer_record_and_decision_encoding() {
        let addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(parse_bind_peer(b"7 127.0.0.1:54321"), Some((7, addr)));
        assert_eq!(parse_bind_peer(b" 7   127.0.0.1:54321 "), Some((7, addr)));
        assert!(parse_bind_peer(b"127.0.0.1:54321").is_none());
        assert!(parse_bind_peer(b"x 127.0.0.1:54321").is_none());
        assert_eq!(
            bind_decision(1, 0x01020304),
            [1, 0, 0, 0, 4, 1, 2, 3, 4],
            "ACCEPT 载荷为 4 字节大端候选 id"
        );
        assert_eq!(bind_decision(2, 7), [2, 0, 0, 0, 4, 0, 0, 0, 7]);
        assert_eq!(
            bind_open_target("127.0.0.1", 8, Some(Duration::from_secs(30))),
            "bind:127.0.0.1:0|8|30000"
        );
        assert_eq!(bind_open_target("::1", 2, None), "bind:[::1]:0|2|0");
        assert_eq!(
            bind_open_target("127.0.0.1", 4, Some(Duration::from_millis(800))),
            "bind:127.0.0.1:0|4|800"
        );
    }

    #[test]
    fn socks5_bind_queue_full_backpressures_until_candidate_rejected() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("bind-backpressure") else {
            return;
        };
        let mut session = RawBindSession::open(
            &deployed.client,
            &bind_open_target("127.0.0.1", 1, Some(Duration::from_secs(30))),
        );
        let bound = session.wait_bound(Duration::from_secs(10));

        let mut peer1 = TcpStream::connect(bound).unwrap();
        let (cid1, addr1) = session.next_peer(Duration::from_secs(10));
        assert_eq!(addr1.port(), peer1.local_addr().unwrap().port());

        // 队列上限 1 且已呈现 cid1：新连接不再被 accept 后立即关闭，而是留在监听 backlog 背压。
        let mut peer2 = TcpStream::connect(bound).unwrap();
        thread::sleep(Duration::from_millis(200));
        assert!(
            peer_open(&mut peer2),
            "队列满时应挂起新连接形成背压，而不是 accept 后关闭"
        );

        // 拒绝队首候选后释放槽位，daemon 恢复 accept 并把排在 backlog 的 peer2 呈现出来。
        session.send_decision(2, cid1);
        assert!(
            peer_closed(&mut peer1, Duration::from_secs(5)),
            "被拒绝的候选应被关闭"
        );
        let (cid2, addr2) = session.next_peer(Duration::from_secs(10));
        assert_eq!(cid2, cid1 + 1);
        assert_eq!(addr2.port(), peer2.local_addr().unwrap().port());

        // 接受背压恢复后的候选，验证数据桥接。
        session.send_decision(1, cid2);
        blocking_peer(&mut peer2);
        peer2.write_all(b"from-backpressured-peer").unwrap();
        assert_eq!(
            session.wait_data(b"from-backpressured-peer".len(), Duration::from_secs(10)),
            b"from-backpressured-peer"
        );
        session.send_raw(b"to-peer");
        let mut reply = [0u8; 7];
        peer2.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"to-peer");

        session.shutdown();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_bind_candidate_timeout_prunes_stale_peers_and_advances_queue() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("bind-timeout-prune") else {
            return;
        };
        let candidate_timeout = Duration::from_millis(1200);
        let mut session = RawBindSession::open(
            &deployed.client,
            &bind_open_target("127.0.0.1", 2, Some(candidate_timeout)),
        );
        let bound = session.wait_bound(Duration::from_secs(10));

        // peer1 立即成为已呈现候选；600ms 后 peer2 入队等待（尚未呈现）。
        let mut peer1 = TcpStream::connect(bound).unwrap();
        let (cid1, addr1) = session.next_peer(Duration::from_secs(10));
        assert_eq!(addr1.port(), peer1.local_addr().unwrap().port());
        thread::sleep(Duration::from_millis(600));
        let mut peer2 = TcpStream::connect(bound).unwrap();

        // 再等 800ms：peer1 已超过 1200ms 被清理关闭，peer2 仅约 800ms 仍存活并被提升呈现。
        thread::sleep(Duration::from_millis(800));
        let (cid2, addr2) = session.next_peer(Duration::from_secs(5));
        assert_eq!(cid2, cid1 + 1);
        assert_eq!(addr2.port(), peer2.local_addr().unwrap().port());
        assert!(
            peer_closed(&mut peer1, Duration::from_secs(5)),
            "超时的已呈现候选应被清理关闭"
        );
        assert!(peer_open(&mut peer2), "未超时的排队候选应保持打开并被呈递");

        // 不对 peer2 决策，等待其自身超时：应被清理关闭且不阻塞后续新候选。
        thread::sleep(Duration::from_millis(1000));
        assert!(
            peer_closed(&mut peer2, Duration::from_secs(5)),
            "超时的未决策候选应被清理关闭"
        );
        let mut peer3 = TcpStream::connect(bound).unwrap();
        let (cid3, addr3) = session.next_peer(Duration::from_secs(10));
        assert_eq!(cid3, cid2 + 1);
        assert_eq!(addr3.port(), peer3.local_addr().unwrap().port());

        session.send_decision(1, cid3);
        blocking_peer(&mut peer3);
        peer3.write_all(b"after-timeout-prune").unwrap();
        assert_eq!(
            session.wait_data(b"after-timeout-prune".len(), Duration::from_secs(10)),
            b"after-timeout-prune"
        );

        session.shutdown();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_bind_request_policy_extension_is_enforced() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "dsw-socks5-bind-ext-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        let socks = Socks5TunnelServer::start(
            "tun_socks_bind_ext".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: Vec::new(),
                denied_cidrs: Vec::new(),
                username: None,
                password: None,
                bind_host: "127.0.0.1".into(),
                ..Socks5Options::default()
            },
        )
        .expect("启动 SOCKS5");
        let socks_port = socks.port();

        let send_ext = |ctrl: &mut TcpStream, body: &str| {
            crate::proxy_chain::socks5_greet(ctrl, None).unwrap();
            let json = body.as_bytes();
            ctrl.write_all(&[0x05, 0x02, 0x00, 0xF0]).unwrap();
            ctrl.write_all(&(json.len() as u32).to_be_bytes()).unwrap();
            ctrl.write_all(json).unwrap();
        };

        // 1) 请求级白名单允许 127/8 → 对端被接受并完成数据桥接
        let mut ctrl = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        ctrl.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        send_ext(
            &mut ctrl,
            r#"{"allowedCidrs":["127.0.0.0/8"],"idleTimeoutSecs":2}"#,
        );
        let mut first = [0u8; 10];
        ctrl.read_exact(&mut first).unwrap();
        assert_eq!(&first[..2], &[0x05, 0x00], "扩展 BIND 首应答应成功");
        let bound_port = u16::from_be_bytes([first[8], first[9]]);
        let peer_handle = std::thread::spawn(move || {
            let mut peer = TcpStream::connect(("127.0.0.1", bound_port)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            peer.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut req = [0u8; 7];
            peer.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"ext-req");
            peer.write_all(b"ext-resp").unwrap();
            let mut end = [0u8; 1];
            let _ = peer.read(&mut end);
        });
        let mut second = [0u8; 10];
        ctrl.read_exact(&mut second).unwrap();
        assert_eq!(&second[..2], &[0x05, 0x00]);
        ctrl.write_all(b"ext-req").unwrap();
        let mut resp = [0u8; 8];
        ctrl.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"ext-resp");
        ctrl.shutdown(Shutdown::Both).ok();
        peer_handle.join().unwrap();

        // 2) 请求级白名单仅 10/8 + idleTimeoutSecs=1 → 拒绝 127 候选并超时 rep=0x04
        let mut ctrl2 = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        ctrl2
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        ctrl2
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        send_ext(
            &mut ctrl2,
            r#"{"allowedCidrs":["10.0.0.0/8"],"idleTimeoutSecs":1}"#,
        );
        let mut first2 = [0u8; 10];
        ctrl2.read_exact(&mut first2).unwrap();
        assert_eq!(first2[1], 0x00);
        let bound_port2 = u16::from_be_bytes([first2[8], first2[9]]);
        let peer2 = std::thread::spawn(move || {
            let mut peer = TcpStream::connect(("127.0.0.1", bound_port2)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut end = [0u8; 1];
            matches!(peer.read(&mut end), Ok(0) | Err(_))
        });
        assert!(peer2.join().unwrap(), "请求级白名单外对端应被关闭");
        let mut second2 = [0u8; 10];
        ctrl2.read_exact(&mut second2).unwrap();
        assert_eq!(second2[0], 0x05);
        assert_eq!(second2[1], 0x04, "请求级空闲超时应回 rep=0x04");

        // 3) 请求 bindHost 试图把回环放宽到 0.0.0.0 → 首应答失败
        let mut ctrl3 = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        ctrl3
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        send_ext(&mut ctrl3, r#"{"bindHost":"0.0.0.0"}"#);
        let mut first3 = [0u8; 10];
        ctrl3.read_exact(&mut first3).unwrap();
        assert_eq!(first3[0], 0x05);
        assert_eq!(first3[1], 0x01, "回环 bindHost 不可被请求放宽");

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn local_socks5_relays_two_streams_through_real_php_carrier() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-socks5-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let server = PhpServer::start(dir.clone());
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", server.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("部署 PHP 隧道载体");
        assert!(
            deployed.persistent && deployed.client.is_persistent(),
            "应启用常驻 PHP 端点"
        );
        let echo = StreamEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_test".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                // 故意用 600ms 短窗口：连接需跨越多次 pull 重连仍保持存活。
                window_ms: 600,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                denied_cidrs: Vec::new(),
                username: None,
                password: None,
                bind_host: "127.0.0.1".into(),
                ..Socks5Options::default()
            },
        )
        .expect("启动本地 SOCKS5");

        // 元数据目标被确定性拦截（SOCKS5 rep=2）
        {
            let mut stream = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
            let error =
                crate::proxy_chain::socks5_connect(&mut stream, "169.254.169.254", 80).unwrap_err();
            assert!(error.contains("rep=2"), "{error}");
        }

        // 两条并发本地连接 → 同一载体上的两条逻辑流
        let echo_port = echo.port();
        let socks_port = socks.port();
        std::thread::scope(|scope| {
            for index in 0..2u8 {
                scope.spawn(move || {
                    let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
                    crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo_port)
                        .unwrap();
                    let first = format!("socks-{index}-payload");
                    stream.write_all(first.as_bytes()).unwrap();
                    let mut echoed = vec![0u8; first.len()];
                    stream.read_exact(&mut echoed).unwrap();
                    assert_eq!(echoed, first.as_bytes());

                    // 跨过至少两个 pull 窗口，验证常驻端点保留目标 socket 与流状态。
                    std::thread::sleep(Duration::from_millis(1400));
                    let second = format!("second-{index}");
                    stream.write_all(second.as_bytes()).unwrap();
                    let mut echoed2 = vec![0u8; second.len()];
                    stream.read_exact(&mut echoed2).unwrap();
                    assert_eq!(echoed2, second.as_bytes());

                    let _ = stream.shutdown(Shutdown::Write);
                    let mut end = [0u8; 1];
                    let _ = stream.read(&mut end);
                });
            }
        });

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_udp_association_idle_timeout_closes_control_and_reclaims_streams() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("udp-idle-timeout") else {
            return;
        };
        let udp_echo = UdpEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_udp_idle".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                udp_idle_timeout_secs: 1,
                // 关闭单目标超时，单独验证关联级空闲超时
                udp_target_idle_timeout_secs: 0,
                ..Socks5Options::default()
            },
        )
        .expect("启动带 UDP 空闲超时的 SOCKS5");
        let (mut control, relay) = open_udp_association(socks.port());
        let client_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        udp_exchange(&client_udp, relay, udp_echo.port(), b"udp-idle-echo");

        // 静默超过 1s：关联应关闭控制连接、回收全部目标伪流并停止 UDP 转发。
        thread::sleep(Duration::from_millis(1300));
        control
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut end = [0u8; 1];
        match control.read(&mut end) {
            Ok(0) => {}
            other => panic!("UDP 关联空闲超时应关闭控制连接：{other:?}"),
        }
        client_udp
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let packet = udp_ipv4_packet(udp_echo.port(), b"after-idle");
        client_udp.send_to(&packet, relay).unwrap();
        let mut buf = [0u8; 1024];
        assert!(
            client_udp.recv_from(&mut buf).is_err(),
            "关联结束后的 UDP 中继不应继续转发"
        );

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_udp_multi_target_streams_are_reclaimed_by_lru_and_idle() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("udp-target-reclaim") else {
            return;
        };
        let echo_a = UdpEcho::start();
        let echo_b = UdpEcho::start();
        let echo_c = UdpEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_udp_reclaim".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                // 关闭关联级超时，验证单目标回收期间关联保持存活
                udp_idle_timeout_secs: 0,
                udp_target_idle_timeout_secs: 1,
                udp_max_targets: 2,
                ..Socks5Options::default()
            },
        )
        .expect("启动带多目标回收的 SOCKS5");
        let (_control, relay) = open_udp_association(socks.port());
        let client_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        udp_exchange(&client_udp, relay, echo_a.port(), b"target-a");
        udp_exchange(&client_udp, relay, echo_b.port(), b"target-b");
        // 达到 udpMaxTargets=2 后访问第三个目标：按 LRU 回收最久未活动的 A 再建流。
        udp_exchange(&client_udp, relay, echo_c.port(), b"target-c");
        // 再次访问 A：应能重新建流（并淘汰当前最久未活动的 B）。
        udp_exchange(&client_udp, relay, echo_a.port(), b"target-a-again");

        // 静默超过单目标空闲超时 1s：目标伪流被逐个回收，但关联本身仍存活。
        thread::sleep(Duration::from_millis(1300));
        udp_exchange(&client_udp, relay, echo_b.port(), b"target-b-after-idle");

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_udp_max_targets_validation_rejects_out_of_range() {
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            "http://127.0.0.1:1/.dsw_t_udp_validation.php",
            "token",
            &settings,
        );
        for max_targets in [0u32, 65] {
            let result = Socks5TunnelServer::start(
                "tun_socks_udp_bad".into(),
                client.clone(),
                Socks5Options {
                    udp_max_targets: max_targets,
                    ..Socks5Options::default()
                },
            );
            let Err(error) = result else {
                panic!("udpMaxTargets={max_targets} 应被拒绝");
            };
            assert!(error.contains("udpMaxTargets"), "{error}");
        }
    }

    #[test]
    fn dns_resolver_caches_results_and_applies_resolution_policy() {
        let server = FakeResolveServer::start();
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(server.endpoint(), "token", &settings);
        let resolver = DnsResolver::new(
            client,
            Some(Duration::from_millis(300)),
            Some(Duration::from_millis(300)),
            DnsPrefer::Any,
            true,
        );
        let expected = vec![
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "127.0.0.2".parse::<IpAddr>().unwrap(),
        ];

        // 1) 正缓存 + host 归一化（大小写/尾点命中同一缓存项）
        assert_eq!(resolver.resolve_host("Example.Test.").unwrap(), expected);
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
        assert_eq!(resolver.resolve_host("example.test").unwrap(), expected);
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);

        // 2) 多 IP 轮询：缓存命中时仍按顺序切换固定 IP
        let guard = TargetGuard::default();
        assert_eq!(
            resolver.pinned(&guard, "example.test").unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            resolver.pinned(&guard, "example.test").unwrap(),
            "127.0.0.2"
        );
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);

        // 3) 负缓存：空结果在 TTL 内只请求一次
        assert!(resolver.resolve_host("empty.test").unwrap().is_empty());
        assert!(resolver.resolve_host("empty.test").unwrap().is_empty());
        assert_eq!(server.hits.load(Ordering::SeqCst), 2);

        // 4) TTL 过期后重新请求目标侧解析
        thread::sleep(Duration::from_millis(350));
        assert_eq!(resolver.resolve_host("example.test").unwrap(), expected);
        assert_eq!(server.hits.load(Ordering::SeqCst), 3);

        // 5) 优先 IPv6：只选 IPv6 候选；全部解析 IP 仍须通过策略复检
        let resolver_v6 = DnsResolver::new(
            PhpCarrierClient::new(server.endpoint(), "token", &settings),
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(30)),
            DnsPrefer::Ipv6,
            true,
        );
        assert_eq!(resolver_v6.pinned(&guard, "v6.test").unwrap(), "::1");
        let v4_only = TargetGuard::new(&["127.0.0.0/8".into()], &[]).unwrap();
        assert!(matches!(
            resolver_v6.pinned(&v4_only, "v6.test"),
            Err(TargetReject::Policy)
        ));
    }

    #[test]
    fn socks5_dns_prefer_validation_rejects_unknown_policy() {
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            "http://127.0.0.1:1/.dsw_t_dns_validation.php",
            "token",
            &settings,
        );
        let result = Socks5TunnelServer::start(
            "tun_socks_dns_bad".into(),
            client,
            Socks5Options {
                dns_prefer: "ipv5".into(),
                ..Socks5Options::default()
            },
        );
        let Err(error) = result else {
            panic!("dnsPrefer=ipv5 应被拒绝");
        };
        assert!(error.contains("dnsPrefer"), "{error}");
    }

    #[test]
    fn socks5_progressive_backoff_and_global_threshold_lockout() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("auth-backoff-global") else {
            return;
        };
        let alerts: Arc<Mutex<Vec<SocksAuditAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_alerts = Arc::clone(&alerts);
        let sink: SocksAuditSink = Arc::new(move |alert| {
            sink_alerts.lock().unwrap().push(alert);
        });
        let socks = Socks5TunnelServer::start_with_audit(
            "tun_socks_backoff_global".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 2000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                username: Some("alice".into()),
                password: Some("s3cret!".into()),
                auth_max_failures: 10,
                auth_username_max_failures: 10,
                auth_window_secs: 60,
                auth_lockout_secs: 1,
                auth_backoff_base_ms: 120,
                auth_backoff_max_ms: 200,
                auth_global_max_failures: 3,
                ..Socks5Options::default()
            },
            Some(sink),
        )
        .expect("启动带渐进退避与全局阈值的 SOCKS5");
        let socks_port = socks.port();
        let bad = ("alice".to_string(), "wrong".to_string());
        let attempt = |label: &str| -> Duration {
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let started = Instant::now();
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&bad)).unwrap_err();
            assert!(
                error.contains("密码") || error.contains("认证"),
                "{label}: {error}"
            );
            // 等待服务端完成失败计数/审计后关闭连接，避免客户端先返回造成竞态。
            let mut closed = [0u8; 1];
            let _ = stream.read(&mut closed);
            started.elapsed()
        };
        let _first = attempt("第一次失败无退避");
        let second = attempt("第二次失败应退避 120ms");
        assert!(
            second >= Duration::from_millis(100),
            "第二次认证失败应施加渐进退避，实际 {second:?}"
        );
        let third = attempt("第三次失败应退避封顶 200ms");
        assert!(
            third >= Duration::from_millis(180),
            "第三次认证失败应按指数退避并封顶 200ms，实际 {third:?}"
        );

        let wait_for_alerts = |min: usize| {
            for _ in 0..100 {
                if alerts.lock().unwrap().len() >= min {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            panic!(
                "等待审计告警超时（当前 {} 条）",
                alerts.lock().unwrap().len()
            );
        };
        wait_for_alerts(4);
        {
            let got = alerts.lock().unwrap();
            let failed: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthFailed)
                .collect();
            assert_eq!(failed.len(), 3);
            assert_eq!(
                failed
                    .iter()
                    .map(|alert| alert.attempts)
                    .collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            let lockouts: Vec<&SocksAuditAlert> = got
                .iter()
                .filter(|alert| alert.kind == SocksAuditKind::AuthLockout)
                .collect();
            assert_eq!(lockouts.len(), 1);
            assert_eq!(lockouts[0].scope, SocksAuditScope::Global);
            assert_eq!(lockouts[0].attempts, 3);
            assert_eq!(lockouts[0].max_attempts, 3);
            assert_eq!(lockouts[0].lockout_secs, 1);
        }
        let locks = socks.auth_locks();
        assert!(
            locks
                .iter()
                .any(|lock| lock.scope == "global" && lock.target == "*"),
            "全局锁应出现在锁定清单：{locks:?}"
        );

        // 全局锁期间正确凭据也被直接拒绝，且不重复刷审计。
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let error = crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap_err();
            assert!(!error.is_empty());
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(alerts.lock().unwrap().len(), 4, "全局锁定期不应新增审计");

        // 全局锁过期后正确凭据恢复可用，并清除失败计数/锁状态。
        thread::sleep(Duration::from_millis(1000));
        let echo = StreamEcho::start();
        {
            let good = ("alice".to_string(), "s3cret!".to_string());
            let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut stream, Some(&good)).unwrap();
            crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
            stream.write_all(b"ok").unwrap();
            let mut echoed = [0u8; 2];
            stream.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"ok");
        }
        assert!(socks.auth_locks().is_empty());

        // 全部解锁可手工清除全局锁与失败计数。
        let _ = attempt("重新记录一次失败");
        let counts = socks.unlock_auth(None, None);
        assert!(counts.global || counts.ips > 0 || counts.usernames > 0);
        assert!(socks.auth_locks().is_empty());

        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks5_auth_backoff_validation_rejects_inverted_limits() {
        let settings = AppSettings::default();
        let client = PhpCarrierClient::new(
            "http://127.0.0.1:1/.dsw_t_auth_validation.php",
            "token",
            &settings,
        );
        let result = Socks5TunnelServer::start(
            "tun_socks_auth_bad".into(),
            client,
            Socks5Options {
                auth_backoff_base_ms: 200,
                auth_backoff_max_ms: 100,
                ..Socks5Options::default()
            },
        );
        let Err(error) = result else {
            panic!("authBackoffMaxMs < authBackoffBaseMs 应被拒绝");
        };
        assert!(error.contains("authBackoffMaxMs"), "{error}");
    }

    #[test]
    fn proactive_carrier_rollover_preserves_socks_stream() {
        let Some((_server, deployed)) = deploy_socks_test_carrier("rollover") else {
            return;
        };
        deployed.client.set_rollover_interval_ms(200);
        assert_eq!(deployed.client.rollover_interval_ms(), 200);
        let echo = StreamEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_rollover".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 3000,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                ..Socks5Options::default()
            },
        )
        .expect("启动带主动 Rollover 的 SOCKS5");
        let mut stream = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
        crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
        stream.write_all(b"before-rollover").unwrap();
        let mut echoed = [0u8; 15];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"before-rollover");

        // 静默 900ms：底层 pull HTTP 连接应已主动轮换多次（200ms/次），
        // 但同一本地 SOCKS 逻辑流与会话保持不断开。
        thread::sleep(Duration::from_millis(900));
        stream.write_all(b"after-rollover").unwrap();
        let mut echoed2 = [0u8; 14];
        stream.read_exact(&mut echoed2).unwrap();
        assert_eq!(&echoed2, b"after-rollover");

        let health = deployed.client.health_check();
        assert!(health.healthy, "健康检查应通过：{health:?}");
        assert_eq!(health.rollover_interval_ms, 200);
        assert!(
            health.metrics.pull_windows >= 3,
            "应发生多次 pull 窗口切换：{health:?}"
        );
        assert!(
            health.metrics.rollovers >= 2,
            "主动轮换应计入 rollovers：{health:?}"
        );
        socks.stop();
        deployed.client.destroy();
    }

    #[test]
    fn socks_instance_lost_fast_fails_and_closes_logical_streams() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        if !std::process::Command::new("python3")
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            eprintln!("跳过：需要 python3 运行漂移反代夹具");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("dsw-socks5-lost-{}", uuid::Uuid::new_v4().simple()));
        let webroot = dir.join("web");
        std::fs::create_dir_all(&webroot).unwrap();
        let php = PhpServer::start(dir.clone());
        let proxy = DriftProxy::start(php.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            webroot.to_str(),
            None,
            None,
        )
        .expect("经漂移反代部署 PHP 载体");
        assert!(deployed.persistent);
        let echo = StreamEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_lost".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 300,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                ..Socks5Options::default()
            },
        )
        .expect("启动 SOCKS5");
        let mut stream = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        crate::proxy_chain::socks5_greet(&mut stream, None).unwrap();
        crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", echo.port()).unwrap();
        stream.write_all(b"before-lost").unwrap();
        let mut echoed = [0u8; 11];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"before-lost");

        // 下一个 pull 窗口收到新节点身份后应立即判定 INSTANCE_LOST，
        // 关闭全部本地逻辑流且 pull_loop 停止重试。
        proxy.switch_to_b();
        let mut buf = [0u8; 8];
        let closed = match stream.read(&mut buf) {
            Ok(0) => true,
            Ok(count) => panic!("收到意外数据 {count} 字节"),
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ),
        };
        assert!(closed, "INSTANCE_LOST 后本地 SOCKS 逻辑流应快速关闭");

        let health = deployed.client.health_check();
        assert!(
            health.instance_lost.is_some(),
            "健康检查应返回 instanceLost：{health:?}"
        );
        assert!(!health.healthy && !health.ok, "{health:?}");
        let windows = health.metrics.pull_windows;
        thread::sleep(Duration::from_millis(650));
        let later = deployed.client.carrier_metrics();
        assert_eq!(
            later.pull_windows, windows,
            "INSTANCE_LOST 后 pull_loop 不应继续发起 pull 窗口"
        );

        socks.stop();
        deployed.client.destroy();
        drop(proxy);
        drop(php);
    }

    #[test]
    fn socks_auto_rebind_recovers_after_instance_lost() {
        if !php_available() || cfg!(windows) {
            eprintln!("跳过：需要 POSIX 上的 php 与多 worker 内置服务器");
            return;
        }
        if !std::process::Command::new("python3")
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            eprintln!("跳过：需要 python3 运行漂移反代夹具");
            return;
        }
        let root_a = std::env::temp_dir().join(format!(
            "dsw-socks5-auto-a-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let root_b = std::env::temp_dir().join(format!(
            "dsw-socks5-auto-b-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let web_a = root_a.join("web");
        let web_b = root_b.join("web");
        let tmp_b = root_b.join("tmp");
        std::fs::create_dir_all(&web_a).unwrap();
        std::fs::create_dir_all(&web_b).unwrap();
        std::fs::create_dir_all(&tmp_b).unwrap();
        let php_a = PhpServer::start(root_a.clone());
        let php_b = PhpServer::start_with_tmpdir(root_b.clone(), Some(tmp_b));
        let proxy = DriftProxy::start_with_failover(php_a.port, php_b.port);
        let shell_endpoint = format!("http://127.0.0.1:{}/web/shell.php", proxy.port);
        let settings = AppSettings::default();
        let deployed = deploy_php_carrier(
            &FileOnlyProtocol,
            &DummySession,
            &settings,
            &shell_endpoint,
            web_a.to_str(),
            None,
            None,
        )
        .expect("部署 Pod A PHP 载体");
        assert!(deployed.persistent);
        let filename = std::path::Path::new(&deployed.remote_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        std::fs::copy(&deployed.remote_path, web_b.join(&filename))
            .expect("复制载体端点文件到 Pod B");
        let cleanup_a = PhpCarrierClient::new(
            format!("http://127.0.0.1:{}/web/{filename}", php_a.port),
            deployed.token.clone(),
            &settings,
        );

        let echo = StreamEcho::start();
        let socks = Socks5TunnelServer::start(
            "tun_socks_autorebind".into(),
            deployed.client.clone(),
            Socks5Options {
                bind: "127.0.0.1:0".into(),
                window_ms: 500,
                allowed_cidrs: vec!["127.0.0.0/8".into()],
                auto_rebind: true,
                ..Socks5Options::default()
            },
        )
        .expect("启动开启自动重绑的 SOCKS5");
        let open_stream = |target_port: u16| -> Result<TcpStream, String> {
            let mut stream = TcpStream::connect(("127.0.0.1", socks.port()))
                .map_err(|error| format!("连接 SOCKS5 失败：{error}"))?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut stream, None)?;
            crate::proxy_chain::socks5_connect(&mut stream, "127.0.0.1", target_port)?;
            Ok(stream)
        };
        let mut first = open_stream(echo.port()).expect("rebind 前建立 SOCKS 流");
        first.write_all(b"before-auto").unwrap();
        let mut echoed = [0u8; 11];
        first.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"before-auto");

        // 切换到 Pod B（独立 TMPDIR，无旧 daemon）：下一 pull 触发 INSTANCE_LOST，
        // pull_loop 关闭旧逻辑流并自动 rebind 到 Pod B 新 daemon。
        proxy.switch_to_b();
        let mut buf = [0u8; 8];
        let closed = match first.read(&mut buf) {
            Ok(0) => true,
            Ok(count) => panic!("收到意外数据 {count} 字节"),
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ),
        };
        assert!(closed, "自动重绑前旧逻辑流应快速关闭");

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut recovered = false;
        let mut last_error = String::new();
        while std::time::Instant::now() < deadline {
            match open_stream(echo.port()) {
                Ok(mut stream) => {
                    if stream.write_all(b"after-auto-rebind").is_ok() {
                        let mut out = [0u8; 17];
                        match stream.read_exact(&mut out) {
                            Ok(()) => {
                                assert_eq!(&out, b"after-auto-rebind");
                                recovered = true;
                                break;
                            }
                            Err(error) => last_error = format!("读取回显失败：{error}"),
                        }
                    }
                }
                Err(error) => last_error = error,
            }
            thread::sleep(Duration::from_millis(120));
        }
        assert!(recovered, "自动重绑后新 SOCKS 流应恢复转发：{last_error}");

        let health = deployed.client.health_check();
        assert!(health.healthy && health.ok, "{health:?}");
        assert!(health.instance_lost.is_none(), "{health:?}");
        assert!(
            health.metrics.rebinds >= 1,
            "自动重绑应计入 rebinds：{health:?}"
        );
        assert_eq!(
            health
                .affinity
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-2")
        );
        assert_eq!(
            health.affinity.cookies.get("SERVERID").map(String::as_str),
            Some("node-B")
        );

        socks.stop();
        deployed.client.destroy();
        cleanup_a.destroy();
        drop(proxy);
        drop(php_b);
        drop(php_a);
    }

    #[test]
    fn socks5_udp_associate_works_with_python_and_node_daemons() {
        for runtime in [
            crate::tunnel::webshell::TunnelRuntime::Python,
            crate::tunnel::webshell::TunnelRuntime::Node,
        ] {
            let Some((_server, deployed)) = deploy_cgi_socks_test_carrier(runtime) else {
                continue;
            };
            assert!(
                deployed.persistent,
                "{} daemon 应启用常驻模式",
                runtime.label()
            );
            let udp_echo = UdpEcho::start();
            let socks = Socks5TunnelServer::start(
                format!("tun_{}_udp", runtime.label().to_ascii_lowercase()),
                deployed.client.clone(),
                Socks5Options {
                    bind: "127.0.0.1:0".into(),
                    window_ms: 500,
                    allowed_cidrs: vec!["127.0.0.0/8".into()],
                    ..Socks5Options::default()
                },
            )
            .expect("启动 SOCKS5");
            let (_control, relay) = open_udp_association(socks.port());
            let client_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
            client_udp
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let first = format!("{}-udp-one", runtime.label());
            udp_exchange(&client_udp, relay, udp_echo.port(), first.as_bytes());

            // 跨过 pull 窗口：daemon 必须保留 UDP 伪流与窗口状态。
            thread::sleep(Duration::from_millis(700));
            let second = format!("{}-udp-two", runtime.label());
            udp_exchange(&client_udp, relay, udp_echo.port(), second.as_bytes());

            let health = deployed.client.health_check();
            assert!(
                health.healthy && health.ok && health.persistent,
                "{}: {health:?}",
                runtime.label()
            );
            socks.stop();
            deployed.client.destroy();
        }
    }

    #[test]
    fn socks5_bind_works_with_python_and_node_daemons() {
        for runtime in [
            crate::tunnel::webshell::TunnelRuntime::Python,
            crate::tunnel::webshell::TunnelRuntime::Node,
        ] {
            let Some((_server, deployed)) = deploy_cgi_socks_test_carrier(runtime) else {
                continue;
            };
            assert!(
                deployed.persistent,
                "{} daemon 应启用常驻模式",
                runtime.label()
            );
            let socks = Socks5TunnelServer::start(
                format!("tun_{}_bind", runtime.label().to_ascii_lowercase()),
                deployed.client.clone(),
                Socks5Options {
                    bind: "127.0.0.1:0".into(),
                    window_ms: 500,
                    allowed_cidrs: vec!["127.0.0.0/8".into()],
                    bind_host: "127.0.0.1".into(),
                    bind_allowed_cidrs: vec!["127.0.0.0/8".into()],
                    bind_port_min: Some(1),
                    bind_port_max: Some(65535),
                    bind_idle_timeout_secs: 5,
                    ..Socks5Options::default()
                },
            )
            .expect("启动 SOCKS5 BIND");
            let mut ctrl = TcpStream::connect(("127.0.0.1", socks.port())).unwrap();
            ctrl.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            ctrl.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::proxy_chain::socks5_greet(&mut ctrl, None).unwrap();
            ctrl.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            let mut first = [0u8; 10];
            ctrl.read_exact(&mut first).unwrap();
            assert_eq!(first[1], 0x00, "{} BIND 首应答失败", runtime.label());
            assert_eq!(first[3], 0x01);
            let bound_port = u16::from_be_bytes([first[8], first[9]]);
            assert_ne!(bound_port, 0);

            let (ready_tx, ready_rx) = mpsc::channel();
            let peer_handle = std::thread::spawn(move || {
                let mut peer =
                    TcpStream::connect(("127.0.0.1", bound_port)).expect("对端连接 BIND 监听端口");
                peer.set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                peer.set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                ready_tx.send(()).unwrap();
                let mut req = [0u8; 11];
                peer.read_exact(&mut req).unwrap();
                assert_eq!(&req, b"from-client");
                peer.write_all(b"from-peer").unwrap();
                let mut req2 = [0u8; 12];
                peer.read_exact(&mut req2).unwrap();
                assert_eq!(&req2, b"after-window");
                peer.write_all(b"after-peer").unwrap();
                let mut end = [0u8; 1];
                let _ = peer.read(&mut end);
            });
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut second = [0u8; 10];
            ctrl.read_exact(&mut second).unwrap();
            assert_eq!(second[1], 0x00, "{} BIND 第二应答失败", runtime.label());
            assert_eq!(second[3], 0x01);

            ctrl.write_all(b"from-client").unwrap();
            let mut echoed = [0u8; 9];
            ctrl.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"from-peer");

            // 跨过 pull 窗口：BIND 已接受的对端连接应由 daemon 持久保留。
            thread::sleep(Duration::from_millis(700));
            ctrl.write_all(b"after-window").unwrap();
            let mut echoed2 = [0u8; 10];
            ctrl.read_exact(&mut echoed2).unwrap();
            assert_eq!(&echoed2, b"after-peer");

            drop(ctrl);
            peer_handle.join().unwrap();
            socks.stop();
            deployed.client.destroy();
        }
    }

    #[test]
    fn socks5_bind_queue_full_backpressures_for_python_and_node_daemons() {
        for runtime in [
            crate::tunnel::webshell::TunnelRuntime::Python,
            crate::tunnel::webshell::TunnelRuntime::Node,
        ] {
            let Some((_server, deployed)) = deploy_cgi_socks_test_carrier(runtime) else {
                continue;
            };
            let mut session = RawBindSession::open(
                &deployed.client,
                &bind_open_target("127.0.0.1", 1, Some(Duration::from_secs(30))),
            );
            let bound = session.wait_bound(Duration::from_secs(10));

            let mut peer1 = TcpStream::connect(bound).unwrap();
            let (cid1, addr1) = session.next_peer(Duration::from_secs(10));
            assert_eq!(addr1.port(), peer1.local_addr().unwrap().port());

            // 队列上限 1：新连接不应被立即关闭/晋升，保持打开形成背压。
            let mut peer2 = TcpStream::connect(bound).unwrap();
            thread::sleep(Duration::from_millis(300));
            assert!(
                peer_open(&mut peer2),
                "{} daemon 队列满时新连接应保持打开背压",
                runtime.label()
            );

            session.send_decision(2, cid1);
            assert!(
                peer_closed(&mut peer1, Duration::from_secs(5)),
                "{} 被拒绝候选应被关闭",
                runtime.label()
            );
            let (cid2, addr2) = session.next_peer(Duration::from_secs(10));
            assert_eq!(cid2, cid1 + 1);
            assert_eq!(
                addr2.port(),
                peer2.local_addr().unwrap().port(),
                "{} 槽位释放后应晋升挂起的 peer2",
                runtime.label()
            );

            session.send_decision(1, cid2);
            blocking_peer(&mut peer2);
            peer2.write_all(b"from-backpressured-peer").unwrap();
            assert_eq!(
                session.wait_data(b"from-backpressured-peer".len(), Duration::from_secs(10)),
                b"from-backpressured-peer"
            );
            session.send_raw(b"to-peer");
            let mut reply = [0u8; 7];
            peer2.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"to-peer");

            session.shutdown();
            deployed.client.destroy();
        }
    }
}
