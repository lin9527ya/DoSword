//! P5 独立隧道与 C2 中继（核心协议与配额层）。
//!
//! 本模块落地：
//! - [`frame`]：加密信封内的紧凑复用帧（tunnel_id / stream_id / type / seq / len）；
//! - [`mux`]：单载体多路复用状态机（OPEN / DATA / WINDOW_UPDATE / FIN / RST），
//!   每流窗口背压、半关闭与重置透传、关闭后无残留流；
//! - [`carrier`]：载体探测 → 全双工 / 半双工分块 / 双信道 / 短轮询降级决策；
//! - 会话语义：TTL、并发流上限、带宽限速（令牌桶）、流量统计；
//! - 账本：`open_tunnel` 走策略网关（tunnel.open）记 `PENDING`/`COMMITTED`，
//!   `TunnelSession::close` 追加 `tunnel.close` 并写入流量统计。
//!
//! 尚未接线：真实 WebShell 载体（stub 侧需新增隧道端点）与本地 SOCKS5 入口。
//! 当前通过 [`MuxEngine`] 帧交换测试完整语义；载体层就绪后直接复用本模块。

pub mod c2;
pub mod carrier;
mod endpoints;
pub mod frame;
mod http_stream;
mod lb;
pub mod mux;
pub mod socks5;
pub mod webshell;
mod ws;

#[cfg(test)]
pub(crate) mod test_util;

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::AppState;
use crate::ledger::{self, LedgerDraft};
use crate::policy::{self, Caller, GateRequest};

use carrier::{CarrierMode, CarrierProbe, select_carrier};
use frame::{Frame, FrameType};
use mux::{MuxConfig, MuxEngine, MuxError, MuxEvent, Role, SendOutcome};

pub const DEFAULT_TTL_SECS: u64 = 300;
pub const MIN_TTL_SECS: u64 = 5;
pub const MAX_TTL_SECS: u64 = 3600;
pub const DEFAULT_MAX_STREAMS: usize = 32;
pub const DEFAULT_MAX_BANDWIDTH_BPS: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelLimits {
    pub ttl_secs: u64,
    pub max_streams: usize,
    /// 0 表示不限速。
    pub max_bandwidth_bytes_per_sec: u64,
    pub initial_window: u32,
    pub max_frame_payload: usize,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_TTL_SECS,
            max_streams: DEFAULT_MAX_STREAMS,
            max_bandwidth_bytes_per_sec: DEFAULT_MAX_BANDWIDTH_BPS,
            initial_window: 256 * 1024,
            max_frame_payload: 16 * 1024,
        }
    }
}

impl TunnelLimits {
    fn normalized(mut self) -> Self {
        self.ttl_secs = self.ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        self.max_streams = self.max_streams.clamp(1, 256);
        self.initial_window = self.initial_window.max(1);
        self.max_frame_payload = self.max_frame_payload.clamp(1, frame::MAX_FRAME_PAYLOAD);
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStats {
    pub frames_sent: u64,
    pub frames_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub streams_opened: u64,
    pub streams_closed: u64,
    pub streams_reset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelOpenRequest {
    /// 对端标识（host:port 或 URL），用于授权/策略预检与账本目标。
    pub peer: String,
    #[serde(default)]
    pub carrier_mode: Option<CarrierMode>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub max_bandwidth_bytes_per_sec: Option<u64>,
    /// 真实 WebShell 载体：用于部署 PHP 隧道端点的活跃会话 id。
    /// 省略时只创建逻辑隧道（不部署端点，用于协议测试 / 纯内存模式）。
    #[serde(default)]
    pub session_id: Option<String>,
    /// 远端 PHP 隧道端点写入目录（缺省取会话探测到的 current_dir）。
    #[serde(default)]
    pub remote_dir: Option<String>,
    /// 常驻 HTTP 载体主动 Connection Rollover 间隔（毫秒；0 关闭；省略用默认 5000ms）。
    #[serde(default)]
    pub carrier_rollover_ms: Option<u64>,
    /// 是否启用跨 Pod Mesh Relay owner 头（`X-DSW-Mesh-Node`）捕获/回带（默认 false；
    /// 开启需策略网关 `tunnel.mesh_relay` 放行，且目标侧仍需 Mesh 配置）。
    #[serde(default)]
    pub mesh_relay: Option<bool>,
    /// 通道级默认自动重绑策略（默认 false）：开启后本隧道的一次性操作（单次转发、
    /// C2 邮箱、目标侧域名解析）在 `INSTANCE_LOST` 时自动重绑一次并重试；单次调用
    /// 的 `autoRebind` 参数可显式覆盖。
    #[serde(default)]
    pub auto_rebind: Option<bool>,
}

/// 令牌桶带宽限速（每次 `try_take` 传入当前时刻，便于测试确定性）。
pub struct BandwidthLimiter {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl BandwidthLimiter {
    pub fn new(rate_per_sec: u64, now: Instant) -> Self {
        let rate = rate_per_sec as f64;
        let capacity = rate.max(1.0);
        Self {
            rate_per_sec: rate,
            capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    /// 尝试消耗 `bytes` 配额；0 速率视为不限速。
    pub fn try_take(&mut self, bytes: u64, now: Instant) -> bool {
        if self.rate_per_sec <= 0.0 {
            return true;
        }
        self.refill(now);
        let needed = bytes as f64;
        if needed > self.capacity {
            return false;
        }
        if self.tokens >= needed {
            self.tokens -= needed;
            true
        } else {
            false
        }
    }
}

fn wire_id(tunnel_id: &str) -> [u8; 8] {
    let digest = Sha256::digest(tunnel_id.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn peer_host(peer: &str) -> String {
    if let Ok(url) = url::Url::parse(peer)
        && let Some(host) = url.host_str()
    {
        return host.to_ascii_lowercase();
    }
    let trimmed = peer.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_ascii_lowercase();
    }
    trimmed.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// 隧道会话：MuxEngine + 配额 / 限速 / 统计 / 账本收尾。
pub struct TunnelSession {
    pub tunnel_id: String,
    pub carrier_mode: CarrierMode,
    pub limits: TunnelLimits,
    pub stats: TunnelStats,
    /// 已部署的真实 WebShell 载体（无载体时为 None）。
    pub carrier: Option<webshell::DeployedCarrier>,
    engine: MuxEngine,
    started_at: Instant,
    last_activity: Instant,
    limiter: BandwidthLimiter,
}

impl TunnelSession {
    pub fn new(
        tunnel_id: String,
        carrier_mode: CarrierMode,
        limits: TunnelLimits,
        now: Instant,
    ) -> Self {
        let limits = limits.normalized();
        let config = MuxConfig {
            initial_window: limits.initial_window,
            max_frame_payload: limits.max_frame_payload,
            max_streams: limits.max_streams,
        };
        let engine = MuxEngine::new(wire_id(&tunnel_id), Role::Client, config);
        let limiter = BandwidthLimiter::new(limits.max_bandwidth_bytes_per_sec, now);
        Self {
            tunnel_id,
            carrier_mode,
            limits: limits.clone(),
            stats: TunnelStats::default(),
            carrier: None,
            engine,
            started_at: now,
            last_activity: now,
            limiter,
        }
    }

    pub fn engine(&self) -> &MuxEngine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut MuxEngine {
        &mut self.engine
    }

    pub fn open_stream(&mut self) -> Result<u32, MuxError> {
        let stream_id = self.engine.open_stream()?;
        self.stats.streams_opened += 1;
        self.last_activity = Instant::now();
        Ok(stream_id)
    }

    pub fn send_data(&mut self, stream_id: u32, data: &[u8]) -> Result<SendOutcome, MuxError> {
        if !data.is_empty() && !self.limiter.try_take(data.len() as u64, Instant::now()) {
            return Ok(SendOutcome::Blocked);
        }
        let outcome = self.engine.send_data(stream_id, data)?;
        if let SendOutcome::Sent(sent) = outcome {
            self.stats.bytes_sent += sent as u64;
        }
        self.last_activity = Instant::now();
        Ok(outcome)
    }

    pub fn ingest(&mut self, frame: Frame) -> Result<Vec<MuxEvent>, MuxError> {
        let payload_len = frame.payload.len() as u64;
        let is_data = frame.frame_type == FrameType::Data;
        let events = self.engine.ingest(frame)?;
        self.stats.frames_received += 1;
        if is_data {
            self.stats.bytes_received += payload_len;
        }
        for event in &events {
            match event {
                MuxEvent::StreamOpened { .. } => self.stats.streams_opened += 1,
                MuxEvent::RemoteFin { .. } => self.stats.streams_closed += 1,
                MuxEvent::Reset { .. } => self.stats.streams_reset += 1,
                _ => {}
            }
        }
        self.last_activity = Instant::now();
        Ok(events)
    }

    pub fn take_outbound(&mut self) -> Vec<Frame> {
        let frames = self.engine.take_outbound();
        self.stats.frames_sent += frames.len() as u64;
        frames
    }

    pub fn close_stream(&mut self, stream_id: u32) -> Result<(), MuxError> {
        self.engine.close_stream(stream_id)
    }

    pub fn reset_stream(&mut self, stream_id: u32) -> Result<(), MuxError> {
        self.engine.reset_stream(stream_id)?;
        self.stats.streams_reset += 1;
        Ok(())
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at) >= Duration::from_secs(self.limits.ttl_secs)
    }

    pub fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_activity)
    }

    pub fn touch(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// 关闭隧道并写账本 `tunnel.close`（含流量统计与残留流数量）。
    pub fn close(self, state: &AppState) -> Result<TunnelStats, String> {
        stop_socks_servers_for_tunnel(state, &self.tunnel_id);
        c2::stop_c2_relays_for_tunnel(state, &self.tunnel_id);
        if let Some(carrier) = &self.carrier {
            carrier.client.destroy();
            webshell::cleanup_remote_payload(state, carrier);
        }
        let streams_left = self.engine.stream_count();
        let duration_ms = self.started_at.elapsed().as_millis() as u64;
        let detail = format!(
            "tunnelId={} carrier={} bytesSent={} bytesReceived={} framesSent={} framesReceived={} \
             streamsOpened={} streamsClosed={} streamsReset={} streamsLeft={} durationMs={duration_ms}",
            self.tunnel_id,
            self.carrier_mode.label(),
            self.stats.bytes_sent,
            self.stats.bytes_received,
            self.stats.frames_sent,
            self.stats.frames_received,
            self.stats.streams_opened,
            self.stats.streams_closed,
            self.stats.streams_reset,
            streams_left,
        );
        let stats_json = serde_json::to_string(&self.stats).unwrap_or_default();
        let draft = LedgerDraft {
            engagement_id: "local".to_string(),
            trace_id: uuid::Uuid::new_v4().simple().to_string(),
            op_id: uuid::Uuid::new_v4().simple().to_string(),
            actor: "human".to_string(),
            target_instance_id: self.tunnel_id.clone(),
            op: "tunnel.close".to_string(),
            params_digest: crate::policy::sha256_hex(&stats_json),
            policy_bundle: state.policy.bundle_name().to_string(),
            policy_id: "tunnel.close".to_string(),
            decision: "ALLOW".to_string(),
            reason_code: "TUNNEL_CLOSED".to_string(),
            phase: "COMMITTED".to_string(),
            detail: truncate_chars(&detail, 600),
            artifacts: "{}".to_string(),
            compensation: "{}".to_string(),
            defense_profile_hash: String::new(),
        };
        ledger::append(state, &draft)?;
        Ok(self.stats)
    }
}

/// 活跃隧道摘要（`tunnel_list` / `tunnel_open` 返回体）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelSummary {
    pub tunnel_id: String,
    pub carrier_mode: CarrierMode,
    pub ttl_secs: u64,
    pub max_streams: usize,
    pub max_bandwidth_bytes_per_sec: u64,
    pub active_streams: usize,
    pub stats: TunnelStats,
    pub expired: bool,
    /// 是否已部署真实 WebShell 载体（PHP 隧道端点）。
    pub carrier_ready: bool,
    /// 载体端点 URL（仅 carrier_ready=true 时有值；不含令牌）。
    pub carrier_endpoint: Option<String>,
}

impl TunnelSession {
    pub fn summary(&self, now: Instant) -> TunnelSummary {
        TunnelSummary {
            tunnel_id: self.tunnel_id.clone(),
            carrier_mode: self.carrier_mode,
            ttl_secs: self.limits.ttl_secs,
            max_streams: self.limits.max_streams,
            max_bandwidth_bytes_per_sec: self.limits.max_bandwidth_bytes_per_sec,
            active_streams: self.engine.stream_count(),
            stats: self.stats.clone(),
            expired: self.is_expired(now),
            carrier_ready: self.carrier.is_some(),
            carrier_endpoint: self
                .carrier
                .as_ref()
                .map(|carrier| carrier.endpoint_url.clone()),
        }
    }
}

/// 回收 TTL 到期隧道并写 `tunnel.close` 账本。
pub fn purge_expired_tunnels(state: &AppState, now: Instant) -> Result<usize, String> {
    let expired: Vec<TunnelSession> = {
        let mut registry = state
            .tunnels
            .lock()
            .map_err(|_| "隧道注册表锁异常".to_string())?;
        let expired_ids: Vec<String> = registry
            .iter()
            .filter(|(_, session)| session.is_expired(now))
            .map(|(id, _)| id.clone())
            .collect();
        expired_ids
            .into_iter()
            .filter_map(|id| registry.remove(&id))
            .collect()
    };
    let mut reaped = 0usize;
    for session in expired {
        session.close(state)?;
        reaped += 1;
    }
    Ok(reaped)
}

/// 把已打开的隧道（可附带已部署载体）登记进 AppState 活跃注册表。
pub fn registry_register(
    state: &AppState,
    mut session: TunnelSession,
    carrier: Option<webshell::DeployedCarrier>,
) -> Result<TunnelSummary, String> {
    session.carrier = carrier;
    let summary = session.summary(Instant::now());
    let mut registry = state
        .tunnels
        .lock()
        .map_err(|_| "隧道注册表锁异常".to_string())?;
    registry.insert(summary.tunnel_id.clone(), session);
    Ok(summary)
}

/// 打开隧道并登记进 AppState 活跃注册表（纯逻辑模式，不部署载体）。
pub fn registry_open(
    state: &AppState,
    request: &TunnelOpenRequest,
) -> Result<TunnelSummary, String> {
    let now = Instant::now();
    let _ = purge_expired_tunnels(state, now)?;
    let session = open_tunnel(state, request)?;
    registry_register(state, session, None)
}

/// 列出活跃隧道（先回收 TTL 到期会话）。
pub fn registry_list(state: &AppState) -> Result<Vec<TunnelSummary>, String> {
    let now = Instant::now();
    let _ = purge_expired_tunnels(state, now)?;
    let registry = state
        .tunnels
        .lock()
        .map_err(|_| "隧道注册表锁异常".to_string())?;
    let mut items: Vec<TunnelSummary> = registry
        .values()
        .map(|session| session.summary(now))
        .collect();
    items.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
    Ok(items)
}

/// 取出某条活跃隧道的载体客户端（不存在/已关闭/未部署载体时报错）。
pub fn carrier_client(
    state: &AppState,
    tunnel_id: &str,
) -> Result<Option<webshell::PhpCarrierClient>, String> {
    let registry = state
        .tunnels
        .lock()
        .map_err(|_| "隧道注册表锁异常".to_string())?;
    let Some(session) = registry.get(tunnel_id) else {
        return Err(format!("隧道不存在或已关闭：{tunnel_id}"));
    };
    Ok(session
        .carrier
        .as_ref()
        .map(|carrier| carrier.client.clone()))
}

/// 通过已部署载体完成一次请求-响应转发（`MuxEngine` ↔ PHP 多路复用器）。
/// 经策略网关 `tunnel.forward`（L2）校验目标（含云元数据地址拦截）并写账本。
pub fn forward_once(
    state: &AppState,
    tunnel_id: &str,
    target: &str,
    input: &[u8],
    max_ms: u64,
) -> Result<Vec<u8>, String> {
    forward_once_with_options(state, tunnel_id, target, input, max_ms, false)
}

/// 单次转发（可选自动重绑）：`auto_rebind=true` 时若事务因 `INSTANCE_LOST` 失败，
/// 重绑一次载体并重试整个事务（可能对非幂等目标重复投递输入）。
pub fn forward_once_with_options(
    state: &AppState,
    tunnel_id: &str,
    target: &str,
    input: &[u8],
    max_ms: u64,
    auto_rebind: bool,
) -> Result<Vec<u8>, String> {
    forward_once_with_policy(
        state,
        tunnel_id,
        target,
        input,
        max_ms,
        if auto_rebind { Some(true) } else { None },
    )
}

/// 单次转发（可覆盖通道级自动重绑策略）：`auto_rebind` 为 `None` 遵循隧道打开时的
/// 默认策略，`Some(true)` 强制重绑重试一次，`Some(false)` 强制关闭。
pub fn forward_once_with_policy(
    state: &AppState,
    tunnel_id: &str,
    target: &str,
    input: &[u8],
    max_ms: u64,
    auto_rebind: Option<bool>,
) -> Result<Vec<u8>, String> {
    if state
        .tunnel_socks
        .lock()
        .map(|servers| {
            servers
                .values()
                .any(|server| server.tunnel_id() == tunnel_id)
        })
        .unwrap_or(false)
    {
        return Err("该隧道正在运行本地 SOCKS5 入口，请先停止后再执行单次转发".to_string());
    }
    if state
        .tunnel_c2
        .lock()
        .map(|relays| relays.values().any(|relay| relay.tunnel_id() == tunnel_id))
        .unwrap_or(false)
    {
        return Err("该隧道正在运行 C2 中继，请先停止后再执行单次转发".to_string());
    }
    let client = carrier_client(state, tunnel_id)?
        .ok_or_else(|| "该隧道未部署 WebShell 载体：打开时请提供 sessionId".to_string())?;
    let host = peer_host(target);
    if host.is_empty() || !target.contains(':') {
        return Err("目标地址不合法（应为 host:port）".to_string());
    }
    let gate = GateRequest::new(
        "tunnel.forward",
        Caller::Human,
        json!({
            "tunnel_id": tunnel_id,
            "target": target,
            "target_host": host,
        }),
    )
    .target(&host);
    policy::run(state, gate, || {
        client.transact_with_auto_rebind_mode(target, input, max_ms, auto_rebind)
    })
}

/// 停止绑定到指定隧道的所有本地 SOCKS5 入口（隧道关闭 / 过期回收时调用）。
pub fn stop_socks_servers_for_tunnel(state: &AppState, tunnel_id: &str) -> usize {
    let removed: Vec<socks5::Socks5TunnelServer> = {
        let Ok(mut servers) = state.tunnel_socks.lock() else {
            return 0;
        };
        let ids: Vec<String> = servers
            .iter()
            .filter(|(_, server)| server.tunnel_id() == tunnel_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| servers.remove(&id))
            .collect()
    };
    let count = removed.len();
    for server in &removed {
        server.stop();
    }
    count
}

/// 关闭活跃隧道并写 `tunnel.close` 账本。
pub fn registry_close(state: &AppState, tunnel_id: &str) -> Result<TunnelStats, String> {
    let session = {
        let mut registry = state
            .tunnels
            .lock()
            .map_err(|_| "隧道注册表锁异常".to_string())?;
        registry
            .remove(tunnel_id)
            .ok_or_else(|| format!("隧道不存在或已关闭：{tunnel_id}"))?
    };
    session.close(state)
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// 打开一条隧道：经策略网关（`tunnel.open`）预检并记 `PENDING` → `COMMITTED`，
/// 返回带配额/限速/统计的 [`TunnelSession`]。
pub fn open_tunnel(state: &AppState, request: &TunnelOpenRequest) -> Result<TunnelSession, String> {
    let host = peer_host(&request.peer);
    if host.is_empty() {
        return Err("peer 不能为空".to_string());
    }
    let mut limits = TunnelLimits::default();
    if let Some(ttl) = request.ttl_secs {
        limits.ttl_secs = ttl;
    }
    if let Some(max_streams) = request.max_streams {
        limits.max_streams = max_streams;
    }
    if let Some(bandwidth) = request.max_bandwidth_bytes_per_sec {
        limits.max_bandwidth_bytes_per_sec = bandwidth;
    }
    let limits = limits.normalized();
    let carrier_mode = request
        .carrier_mode
        .unwrap_or(CarrierMode::HalfDuplexChunked);
    let tunnel_id = format!("tun_{}", uuid::Uuid::new_v4().simple());
    let gate = GateRequest::new(
        "tunnel.open",
        Caller::Human,
        json!({
            "tunnelId": tunnel_id,
            "peer": request.peer,
            "target_host": host,
            "carrierMode": carrier_mode.label(),
            "ttlSecs": limits.ttl_secs,
            "maxStreams": limits.max_streams,
            "maxBandwidthBytesPerSec": limits.max_bandwidth_bytes_per_sec,
            "autoRebind": request.auto_rebind.unwrap_or(false),
        }),
    )
    .target(&host);
    let pass = policy::begin(state, gate)?;
    pass.commit(state);
    Ok(TunnelSession::new(
        tunnel_id,
        carrier_mode,
        limits,
        Instant::now(),
    ))
}

/// 便捷函数：直接根据探测结果选择载体（给命令层/UI 用）。
pub fn negotiate_carrier(probe: &CarrierProbe) -> carrier::CarrierDecision {
    select_carrier(probe)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(client: &mut TunnelSession) -> (MuxEngine, u32) {
        let mut server = MuxEngine::new(
            client.engine().tunnel_id(),
            Role::Server,
            MuxConfig {
                initial_window: client.limits.initial_window,
                max_frame_payload: client.limits.max_frame_payload,
                max_streams: client.limits.max_streams,
            },
        );
        let id = client.open_stream().unwrap();
        for frame in client.take_outbound() {
            server.ingest(frame).unwrap();
        }
        for frame in server.take_outbound() {
            client.ingest(frame).unwrap();
        }
        (server, id)
    }

    #[test]
    fn open_tunnel_denies_cloud_metadata_peer() {
        let state = crate::test_app_state();
        let error = open_tunnel(
            &state,
            &TunnelOpenRequest {
                peer: "169.254.169.254:80".into(),
                carrier_mode: None,
                ttl_secs: None,
                max_streams: None,
                max_bandwidth_bytes_per_sec: None,
                session_id: None,
                remote_dir: None,
                carrier_rollover_ms: None,
                mesh_relay: None,
                auto_rebind: None,
            },
        )
        .err()
        .expect("云元数据地址必须被策略拦截");
        assert!(error.contains("CLOUD_METADATA_BLOCKED"), "{error}");
    }

    #[test]
    fn tunnel_open_and_close_are_recorded_in_ledger_with_stats() {
        let state = crate::test_app_state();
        let request = TunnelOpenRequest {
            peer: "example.com:443".into(),
            carrier_mode: Some(CarrierMode::FullDuplex),
            ttl_secs: Some(60),
            max_streams: Some(4),
            max_bandwidth_bytes_per_sec: None,
            session_id: None,
            remote_dir: None,
            carrier_rollover_ms: None,
            mesh_relay: None,
            auto_rebind: None,
        };
        let mut session = open_tunnel(&state, &request).expect("打开隧道");
        assert_eq!(session.limits.ttl_secs, 60);
        assert_eq!(session.limits.max_streams, 4);

        let (mut server, stream_id) = handshake(&mut session);
        assert!(matches!(
            session.send_data(stream_id, b"ping").unwrap(),
            SendOutcome::Sent(4)
        ));
        for frame in session.take_outbound() {
            let events = server.ingest(frame).unwrap();
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, MuxEvent::Data { .. }))
            );
        }
        server.send_data(stream_id, b"pong").unwrap();
        for frame in server.take_outbound() {
            session.ingest(frame).unwrap();
        }
        session.close_stream(stream_id).unwrap();
        for frame in session.take_outbound() {
            server.ingest(frame).unwrap();
        }
        server.close_stream(stream_id).unwrap();
        for frame in server.take_outbound() {
            session.ingest(frame).unwrap();
        }
        assert_eq!(session.engine().stream_count(), 0);
        assert_eq!(server.stream_count(), 0, "关闭后目标端不应残留流");

        let stats = session.close(&state).expect("关闭隧道写账本");
        assert_eq!(stats.bytes_sent, 4);
        assert_eq!(stats.bytes_received, 4);
        assert!(stats.streams_opened >= 1);

        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        let open_phases: Vec<&str> = entries
            .iter()
            .filter(|entry| entry.op == "tunnel.open")
            .map(|entry| entry.phase.as_str())
            .collect();
        assert_eq!(open_phases, vec!["PENDING", "COMMITTED"]);
        let close = entries
            .iter()
            .find(|entry| entry.op == "tunnel.close")
            .expect("应有 tunnel.close 账本记录");
        assert_eq!(close.reason_code, "TUNNEL_CLOSED");
        assert!(close.detail.contains("bytesSent=4"), "{}", close.detail);
        assert!(close.detail.contains("bytesReceived=4"), "{}", close.detail);
        assert!(close.detail.contains("streamsLeft=0"), "{}", close.detail);
        assert!(crate::ledger::verify(&database).unwrap().ok);
    }

    #[test]
    fn bandwidth_limiter_throttles_with_refill() {
        let start = Instant::now();
        let mut limiter = BandwidthLimiter::new(100, start);
        assert!(limiter.try_take(50, start));
        assert!(!limiter.try_take(60, start), "配额不足应拒绝");
        assert!(limiter.try_take(60, start + Duration::from_secs(1)));
        assert!(
            !limiter.try_take(200, start + Duration::from_secs(2)),
            "单次超过桶容量"
        );
    }

    #[test]
    fn ttl_expiry_is_detected() {
        let now = Instant::now();
        let limits = TunnelLimits {
            ttl_secs: 5,
            ..TunnelLimits::default()
        };
        let session = TunnelSession::new(
            "tun_test".into(),
            CarrierMode::ShortPoll,
            limits,
            now - Duration::from_secs(10),
        );
        assert!(session.is_expired(now));
        let fresh = TunnelSession::new(
            "tun_fresh".into(),
            CarrierMode::ShortPoll,
            TunnelLimits::default(),
            now,
        );
        assert!(!fresh.is_expired(now));
    }

    #[test]
    fn limits_are_clamped_to_safe_ranges() {
        let state = crate::test_app_state();
        let session = open_tunnel(
            &state,
            &TunnelOpenRequest {
                peer: "example.com:443".into(),
                carrier_mode: None,
                ttl_secs: Some(0),
                max_streams: Some(0),
                max_bandwidth_bytes_per_sec: Some(0),
                session_id: None,
                remote_dir: None,
                carrier_rollover_ms: None,
                mesh_relay: None,
                auto_rebind: None,
            },
        )
        .unwrap();
        assert_eq!(session.limits.ttl_secs, MIN_TTL_SECS);
        assert_eq!(session.limits.max_streams, 1);
        assert_eq!(session.limits.max_bandwidth_bytes_per_sec, 0);
    }

    #[test]
    fn forward_once_requires_carrier_and_blocks_cloud_metadata() {
        let state = crate::test_app_state();
        let missing = forward_once(&state, "tun_missing", "127.0.0.1:80", b"x", 1000).unwrap_err();
        assert!(
            missing.contains("不存在") || missing.contains("未部署"),
            "{missing}"
        );

        let mut session = TunnelSession::new(
            "tun_carrier".into(),
            CarrierMode::DualChannel,
            TunnelLimits::default(),
            Instant::now(),
        );
        let probe = CarrierProbe {
            buffering_detected: false,
            ..CarrierProbe::default()
        };
        session.carrier = Some(webshell::DeployedCarrier {
            runtime: webshell::TunnelRuntime::Php,
            client: webshell::PhpCarrierClient::new(
                "http://127.0.0.1:1/.dsw_t_test.php",
                "test-token",
                &dosword_sdk::domain::AppSettings::default(),
            ),
            remote_path: "/tmp/.dsw_t_test.php".into(),
            endpoint_url: "http://127.0.0.1:1/.dsw_t_test.php".into(),
            token: "test-token".into(),
            session_id: None,
            probe: probe.clone(),
            decision: select_carrier(&probe),
            persistent: false,
        });
        state
            .tunnels
            .lock()
            .unwrap()
            .insert("tun_carrier".into(), session);
        assert!(carrier_client(&state, "tun_carrier").unwrap().is_some());

        let error = forward_once(
            &state,
            "tun_carrier",
            "169.254.169.254:80",
            b"GET /latest/meta-data/ HTTP/1.0\r\n\r\n",
            1000,
        )
        .unwrap_err();
        assert!(error.contains("CLOUD_METADATA_BLOCKED"), "{error}");
        assert!(
            state
                .tunnels
                .lock()
                .unwrap()
                .get("tun_carrier")
                .unwrap()
                .carrier
                .is_some(),
            "策略拒绝不应摘除隧道载体"
        );
    }

    #[test]
    fn registry_tracks_lists_closes_and_reaps_expired_tunnels() {
        let state = crate::test_app_state();
        let request = TunnelOpenRequest {
            peer: "example.com:443".into(),
            carrier_mode: Some(CarrierMode::ShortPoll),
            ttl_secs: Some(60),
            max_streams: Some(8),
            max_bandwidth_bytes_per_sec: None,
            session_id: None,
            remote_dir: None,
            carrier_rollover_ms: None,
            mesh_relay: None,
            auto_rebind: None,
        };
        let opened = registry_open(&state, &request).expect("登记隧道");
        let listed = registry_list(&state).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tunnel_id, opened.tunnel_id);
        assert_eq!(listed[0].carrier_mode, CarrierMode::ShortPoll);
        assert_eq!(listed[0].ttl_secs, 60);

        let stats = registry_close(&state, &opened.tunnel_id).expect("关闭隧道");
        assert_eq!(stats.bytes_sent, 0);
        assert!(registry_list(&state).unwrap().is_empty());
        assert!(registry_close(&state, &opened.tunnel_id).is_err());

        // 注入一条已过期隧道，registry_list 应自动回收并写 tunnel.close。
        let expired = TunnelSession::new(
            "tun_expired".into(),
            CarrierMode::ShortPoll,
            TunnelLimits {
                ttl_secs: 5,
                ..TunnelLimits::default()
            },
            Instant::now() - Duration::from_secs(30),
        );
        state
            .tunnels
            .lock()
            .unwrap()
            .insert("tun_expired".into(), expired);
        assert!(registry_list(&state).unwrap().is_empty());
        assert!(state.tunnels.lock().unwrap().is_empty());
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        let close_count = entries
            .iter()
            .filter(|entry| entry.op == "tunnel.close")
            .count();
        assert_eq!(close_count, 2, "手动关闭 + 过期回收各写一条 tunnel.close");
    }
}
