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

pub mod carrier;
pub mod frame;
pub mod mux;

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
    peer.trim()
        .trim_matches(['[', ']'])
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// 隧道会话：MuxEngine + 配额 / 限速 / 统计 / 账本收尾。
pub struct TunnelSession {
    pub tunnel_id: String,
    pub carrier_mode: CarrierMode,
    pub limits: TunnelLimits,
    pub stats: TunnelStats,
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

/// 打开隧道并登记进 AppState 活跃注册表。
pub fn registry_open(
    state: &AppState,
    request: &TunnelOpenRequest,
) -> Result<TunnelSummary, String> {
    let now = Instant::now();
    let _ = purge_expired_tunnels(state, now)?;
    let session = open_tunnel(state, request)?;
    let summary = session.summary(now);
    let mut registry = state
        .tunnels
        .lock()
        .map_err(|_| "隧道注册表锁异常".to_string())?;
    registry.insert(summary.tunnel_id.clone(), session);
    Ok(summary)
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
            },
        )
        .unwrap();
        assert_eq!(session.limits.ttl_secs, MIN_TTL_SECS);
        assert_eq!(session.limits.max_streams, 1);
        assert_eq!(session.limits.max_bandwidth_bytes_per_sec, 0);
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
