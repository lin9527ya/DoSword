//! P5 多路复用状态机：单载体上承载多条逻辑流。
//!
//! 双方各持有一个 [`MuxEngine`]，通过载体交换 [`Frame`]（可注入内存/测试）。
//! 语义：
//! - `OPEN` → `OPEN_OK` 建流；每端接收窗口在 OPEN/OPEN_OK 中声明；
//! - `DATA` 受发送窗口 + 单帧上限约束，窗口耗尽时 [`SendOutcome::Blocked`]（背压）；
//!   接收端在消耗过半窗口后发 `WINDOW_UPDATE`；
//! - `HALF_CLOSE` 只关闭发送方向（TCP FIN 语义），双向都关闭后流从引擎移除；
//! - `RESET` 立即移除流（RST 语义）；
//! - 关闭/重置后的流不再保留在 map 中（无残留流）。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuxConfig {
    /// 每流初始接收窗口（字节）。
    pub initial_window: u32,
    /// 单帧最大载荷（字节），不超过协议上限 64 KiB。
    pub max_frame_payload: usize,
    /// 单引擎最大并发流数。
    pub max_streams: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            initial_window: 256 * 1024,
            max_frame_payload: 16 * 1024,
            max_streams: 64,
        }
    }
}

impl MuxConfig {
    fn window(&self) -> u32 {
        self.initial_window.max(1)
    }

    fn frame_limit(&self) -> usize {
        self.max_frame_payload.clamp(1, MAX_FRAME_PAYLOAD)
    }

    fn stream_limit(&self) -> usize {
        self.max_streams.max(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// 客户端已发 OPEN，等待 OPEN_OK。
    Opening,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Sent(usize),
    /// 发送窗口为 0（或受带宽限速），稍后重试。
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxEvent {
    StreamOpened { stream_id: u32 },
    Data { stream_id: u32, bytes: Vec<u8> },
    RemoteFin { stream_id: u32 },
    Reset { stream_id: u32 },
    WindowUpdated { stream_id: u32, delta: u32 },
    StreamRejected { stream_id: u32 },
    Heartbeat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    InvalidRole(&'static str),
    StreamLimitExceeded,
    UnknownStream(u32),
    StreamNotWritable(u32),
    TunnelMismatch,
    FlowControlViolation(String),
    Protocol(String),
}

impl std::fmt::Display for MuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MuxError::InvalidRole(message) => write!(f, "角色不允许：{message}"),
            MuxError::StreamLimitExceeded => write!(f, "并发流数量超过上限"),
            MuxError::UnknownStream(id) => write!(f, "流不存在：{id}"),
            MuxError::StreamNotWritable(id) => write!(f, "流不可写：{id}"),
            MuxError::TunnelMismatch => write!(f, "帧的 tunnel_id 与当前引擎不匹配"),
            MuxError::FlowControlViolation(message) => write!(f, "流控违规：{message}"),
            MuxError::Protocol(message) => write!(f, "协议错误：{message}"),
        }
    }
}

impl std::error::Error for MuxError {}

struct MuxStream {
    state: StreamState,
    /// 本端还能向对端发送多少字节（对端声明的接收窗口）。
    send_window: u32,
    /// 本端还允许对端发送多少字节（本端声明的接收窗口）。
    recv_window: u32,
    next_seq: u32,
}

pub struct MuxEngine {
    tunnel_id: [u8; 8],
    role: Role,
    config: MuxConfig,
    streams: HashMap<u32, MuxStream>,
    next_stream_id: u32,
    outbound: Vec<Frame>,
}

impl MuxEngine {
    pub fn new(tunnel_id: [u8; 8], role: Role, config: MuxConfig) -> Self {
        Self {
            tunnel_id,
            role,
            config,
            streams: HashMap::new(),
            next_stream_id: 1,
            outbound: Vec::new(),
        }
    }

    pub fn tunnel_id(&self) -> [u8; 8] {
        self.tunnel_id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn has_stream(&self, stream_id: u32) -> bool {
        self.streams.contains_key(&stream_id)
    }

    pub fn stream_state(&self, stream_id: u32) -> Option<StreamState> {
        self.streams.get(&stream_id).map(|stream| stream.state)
    }

    /// 取走本端待发送的帧（交给载体发送）。
    pub fn take_outbound(&mut self) -> Vec<Frame> {
        std::mem::take(&mut self.outbound)
    }

    fn push_stream_frame(&mut self, stream_id: u32, frame_type: FrameType, payload: Vec<u8>) {
        let seq = self
            .streams
            .get_mut(&stream_id)
            .map(|stream| {
                let seq = stream.next_seq;
                stream.next_seq = stream.next_seq.wrapping_add(1);
                seq
            })
            .unwrap_or(0);
        self.outbound.push(Frame::new(
            self.tunnel_id,
            frame_type,
            stream_id,
            seq,
            payload,
        ));
    }

    /// 客户端发起一条新逻辑流（发送 OPEN）。
    pub fn open_stream(&mut self) -> Result<u32, MuxError> {
        self.open_stream_with_target(None)
    }

    /// 客户端发起一条带目标地址的新逻辑流（OPEN 载荷 = 窗口 + `host:port`），
    /// 由隧道载体（如 PHP 端点）据此建立到目标的 TCP 连接。
    pub fn open_stream_to(&mut self, target: &str) -> Result<u32, MuxError> {
        let target = target.trim();
        if target.is_empty()
            || target.len() > crate::tunnel::frame::MAX_OPEN_TARGET_LEN
            || target
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(MuxError::Protocol("OPEN 目标地址非法或过长".to_string()));
        }
        self.open_stream_with_target(Some(target))
    }

    fn open_stream_with_target(&mut self, target: Option<&str>) -> Result<u32, MuxError> {
        if self.role != Role::Client {
            return Err(MuxError::InvalidRole("只有客户端可以主动发起流"));
        }
        if self.streams.len() >= self.config.stream_limit() {
            return Err(MuxError::StreamLimitExceeded);
        }
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(2).max(1);
        let initial_window = self.config.window();
        self.streams.insert(
            stream_id,
            MuxStream {
                state: StreamState::Opening,
                send_window: 0,
                recv_window: initial_window,
                next_seq: 0,
            },
        );
        let mut payload = initial_window.to_be_bytes().to_vec();
        if let Some(target) = target {
            payload.extend_from_slice(target.as_bytes());
        }
        self.push_stream_frame(stream_id, FrameType::Open, payload);
        Ok(stream_id)
    }

    /// 发送一段数据（最多一帧）；窗口耗尽返回 `Blocked`。
    pub fn send_data(&mut self, stream_id: u32, data: &[u8]) -> Result<SendOutcome, MuxError> {
        let frame_limit = self.config.frame_limit();
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Err(MuxError::UnknownStream(stream_id));
        };
        if !matches!(
            stream.state,
            StreamState::Open | StreamState::HalfClosedRemote
        ) {
            return Err(MuxError::StreamNotWritable(stream_id));
        }
        if data.is_empty() {
            return Ok(SendOutcome::Sent(0));
        }
        if stream.send_window == 0 {
            return Ok(SendOutcome::Blocked);
        }
        let length = data.len().min(stream.send_window as usize).min(frame_limit);
        let seq = stream.next_seq;
        stream.next_seq = stream.next_seq.wrapping_add(1);
        stream.send_window -= length as u32;
        let frame = Frame::new(
            self.tunnel_id,
            FrameType::Data,
            stream_id,
            seq,
            data[..length].to_vec(),
        );
        self.outbound.push(frame);
        Ok(SendOutcome::Sent(length))
    }

    /// 关闭本端发送方向（发送 HALF_CLOSE）；幂等。
    pub fn close_stream(&mut self, stream_id: u32) -> Result<(), MuxError> {
        let Some(state) = self.streams.get(&stream_id).map(|stream| stream.state) else {
            return Err(MuxError::UnknownStream(stream_id));
        };
        match state {
            StreamState::Opening | StreamState::Open => {
                self.push_stream_frame(stream_id, FrameType::HalfClose, Vec::new());
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.state = StreamState::HalfClosedLocal;
                }
            }
            StreamState::HalfClosedRemote => {
                self.push_stream_frame(stream_id, FrameType::HalfClose, Vec::new());
                self.streams.remove(&stream_id);
            }
            StreamState::HalfClosedLocal => {}
        }
        Ok(())
    }

    /// 立即重置一条流（发送 RESET 并移除）。
    pub fn reset_stream(&mut self, stream_id: u32) -> Result<(), MuxError> {
        if !self.streams.contains_key(&stream_id) {
            return Err(MuxError::UnknownStream(stream_id));
        }
        self.push_stream_frame(stream_id, FrameType::Reset, Vec::new());
        self.streams.remove(&stream_id);
        Ok(())
    }

    /// 发送心跳帧（stream_id=0）。
    pub fn emit_heartbeat(&mut self) {
        self.outbound.push(Frame::new(
            self.tunnel_id,
            FrameType::Heartbeat,
            0,
            0,
            Vec::new(),
        ));
    }

    /// 处理一条收到的帧，返回上层需要消费的事件。
    pub fn ingest(&mut self, frame: Frame) -> Result<Vec<MuxEvent>, MuxError> {
        if frame.tunnel_id != self.tunnel_id {
            return Err(MuxError::TunnelMismatch);
        }
        let mut events = Vec::new();
        match frame.frame_type {
            FrameType::Open => {
                if self.role != Role::Server {
                    return Err(MuxError::Protocol("OPEN 只能由客户端发起".to_string()));
                }
                if self.streams.contains_key(&frame.stream_id) {
                    return Err(MuxError::Protocol(format!(
                        "重复的 OPEN：{}",
                        frame.stream_id
                    )));
                }
                if self.streams.len() >= self.config.stream_limit() {
                    self.outbound.push(Frame::new(
                        self.tunnel_id,
                        FrameType::Reset,
                        frame.stream_id,
                        0,
                        Vec::new(),
                    ));
                    events.push(MuxEvent::StreamRejected {
                        stream_id: frame.stream_id,
                    });
                    return Ok(events);
                }
                let peer_window = frame
                    .window_hint(self.config.window())
                    .map_err(MuxError::Protocol)?;
                self.streams.insert(
                    frame.stream_id,
                    MuxStream {
                        state: StreamState::Open,
                        send_window: peer_window,
                        recv_window: self.config.window(),
                        next_seq: 0,
                    },
                );
                let local_window = self.config.window();
                self.push_stream_frame(
                    frame.stream_id,
                    FrameType::OpenOk,
                    local_window.to_be_bytes().to_vec(),
                );
                events.push(MuxEvent::StreamOpened {
                    stream_id: frame.stream_id,
                });
            }
            FrameType::OpenOk => {
                if self.role != Role::Client {
                    return Err(MuxError::Protocol("OPEN_OK 只能由服务端发送".to_string()));
                }
                let window = frame
                    .window_hint(self.config.window())
                    .map_err(MuxError::Protocol)?;
                if let Some(stream) = self.streams.get_mut(&frame.stream_id)
                    && stream.state == StreamState::Opening
                {
                    stream.send_window = window;
                    stream.state = StreamState::Open;
                }
            }
            FrameType::Data => {
                if !self.streams.contains_key(&frame.stream_id) {
                    // 已关闭 / 已重置流上的迟到数据：静默丢弃，不产生残留。
                    return Ok(events);
                }
                let initial = self.config.window();
                let mut update_delta: Option<u32> = None;
                {
                    let stream = self
                        .streams
                        .get_mut(&frame.stream_id)
                        .expect("已在上面确认流存在");
                    if stream.state == StreamState::HalfClosedRemote {
                        return Err(MuxError::Protocol(format!(
                            "收到已半关闭流上的 DATA：{}",
                            frame.stream_id
                        )));
                    }
                    let length = frame.payload.len() as u32;
                    if length > stream.recv_window {
                        return Err(MuxError::FlowControlViolation(format!(
                            "流 {} 超出接收窗口（{} > {}）",
                            frame.stream_id, length, stream.recv_window
                        )));
                    }
                    stream.recv_window -= length;
                    if stream.recv_window <= initial / 2 {
                        let delta = initial - stream.recv_window;
                        if delta > 0 {
                            stream.recv_window = initial;
                            update_delta = Some(delta);
                        }
                    }
                }
                events.push(MuxEvent::Data {
                    stream_id: frame.stream_id,
                    bytes: frame.payload,
                });
                if let Some(delta) = update_delta {
                    self.push_stream_frame(
                        frame.stream_id,
                        FrameType::WindowUpdate,
                        delta.to_be_bytes().to_vec(),
                    );
                }
            }
            FrameType::WindowUpdate => {
                let delta = frame.window_delta().map_err(MuxError::Protocol)?;
                if let Some(stream) = self.streams.get_mut(&frame.stream_id) {
                    stream.send_window = stream.send_window.saturating_add(delta);
                    events.push(MuxEvent::WindowUpdated {
                        stream_id: frame.stream_id,
                        delta,
                    });
                }
            }
            FrameType::HalfClose => {
                let Some(state) = self.streams.get(&frame.stream_id).map(|s| s.state) else {
                    return Ok(events);
                };
                match state {
                    StreamState::Opening | StreamState::Open => {
                        if let Some(stream) = self.streams.get_mut(&frame.stream_id) {
                            stream.state = StreamState::HalfClosedRemote;
                        }
                    }
                    StreamState::HalfClosedLocal => {
                        self.streams.remove(&frame.stream_id);
                    }
                    StreamState::HalfClosedRemote => {}
                }
                events.push(MuxEvent::RemoteFin {
                    stream_id: frame.stream_id,
                });
            }
            FrameType::Reset => {
                if self.streams.remove(&frame.stream_id).is_some() {
                    events.push(MuxEvent::Reset {
                        stream_id: frame.stream_id,
                    });
                }
            }
            FrameType::Heartbeat => events.push(MuxEvent::Heartbeat),
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tid() -> [u8; 8] {
        *b"tunnelPX"
    }

    fn pair(config: MuxConfig) -> (MuxEngine, MuxEngine) {
        (
            MuxEngine::new(tid(), Role::Client, config.clone()),
            MuxEngine::new(tid(), Role::Server, config),
        )
    }

    /// 把 from 的出站帧全部交给 to，返回 to 的事件。
    fn pump(from: &mut MuxEngine, to: &mut MuxEngine) -> Vec<MuxEvent> {
        let mut events = Vec::new();
        for frame in from.take_outbound() {
            events.extend(to.ingest(frame).unwrap());
        }
        events
    }

    fn open_and_handshake(client: &mut MuxEngine, server: &mut MuxEngine) -> u32 {
        let stream_id = client.open_stream().unwrap();
        let opened = pump(client, server);
        assert!(
            opened
                .iter()
                .any(|event| matches!(event, MuxEvent::StreamOpened { .. }))
        );
        let _ = pump(server, client);
        assert_eq!(client.stream_state(stream_id), Some(StreamState::Open));
        stream_id
    }

    #[test]
    fn open_stream_to_carries_target_and_server_accepts_it() {
        let (mut client, mut server) = pair(MuxConfig::default());
        let stream_id = client.open_stream_to("127.0.0.1:6379").unwrap();
        let frames = client.take_outbound();
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0].open_target().unwrap().as_deref(),
            Some("127.0.0.1:6379")
        );
        let events = server.ingest(frames.into_iter().next().unwrap()).unwrap();
        assert!(events.iter().any(
            |event| matches!(event, MuxEvent::StreamOpened { stream_id: id } if *id == stream_id)
        ));
        let _ = pump(&mut server, &mut client);
        assert_eq!(client.stream_state(stream_id), Some(StreamState::Open));
        assert!(client.open_stream_to("   ").is_err());
        let too_long = "a".repeat(crate::tunnel::frame::MAX_OPEN_TARGET_LEN + 1);
        assert!(client.open_stream_to(&too_long).is_err());
    }

    #[test]
    fn single_carrier_multiplexes_many_streams() {
        let config = MuxConfig {
            initial_window: 4096,
            max_frame_payload: 1024,
            max_streams: 8,
        };
        let (mut client, mut server) = pair(config);
        let mut ids = Vec::new();
        for _ in 0..8 {
            ids.push(client.open_stream().unwrap());
        }
        let opened = pump(&mut client, &mut server);
        assert_eq!(opened.len(), 8);
        assert_eq!(server.stream_count(), 8);
        let _ = pump(&mut server, &mut client);
        assert!(
            ids.iter()
                .all(|id| client.stream_state(*id) == Some(StreamState::Open))
        );

        // 8 条流各自双向收发
        for id in &ids {
            let payload = format!("req-{id}");
            let sent = client.send_data(*id, payload.as_bytes()).unwrap();
            assert!(matches!(sent, SendOutcome::Sent(n) if n == payload.len()));
        }
        let events = pump(&mut client, &mut server);
        assert_eq!(events.len(), 8);
        for (id, event) in ids.iter().zip(events.iter()) {
            match event {
                MuxEvent::Data { stream_id, bytes } => {
                    assert_eq!(stream_id, id);
                    assert_eq!(bytes, format!("req-{id}").as_bytes());
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
        for id in &ids {
            let payload = format!("resp-{id}");
            server.send_data(*id, payload.as_bytes()).unwrap();
        }
        let events = pump(&mut server, &mut client);
        assert_eq!(events.len(), 8);

        // FIN 双向关闭后两端均无残留流
        for id in &ids {
            client.close_stream(*id).unwrap();
        }
        let events = pump(&mut client, &mut server);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, MuxEvent::RemoteFin { .. }))
                .count(),
            8
        );
        assert_eq!(server.stream_count(), 8, "半关闭后服务端仍可发送");
        for id in &ids {
            // 半关闭：客户端不再能发，服务端仍可发
            assert_eq!(
                client.send_data(*id, b"x").unwrap_err(),
                MuxError::StreamNotWritable(*id)
            );
            assert!(matches!(
                server.send_data(*id, b"tail").unwrap(),
                SendOutcome::Sent(4)
            ));
            server.close_stream(*id).unwrap();
        }
        let events = pump(&mut server, &mut client);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, MuxEvent::RemoteFin { .. }))
                .count(),
            8
        );
        assert_eq!(client.stream_count(), 0);
        assert_eq!(server.stream_count(), 0);
    }

    #[test]
    fn flow_control_window_produces_backpressure_and_resumes() {
        let config = MuxConfig {
            initial_window: 8,
            max_frame_payload: 4,
            max_streams: 4,
        };
        let (mut client, mut server) = pair(config);
        let id = open_and_handshake(&mut client, &mut server);

        assert_eq!(client.send_data(id, b"1234").unwrap(), SendOutcome::Sent(4));
        assert_eq!(client.send_data(id, b"5678").unwrap(), SendOutcome::Sent(4));
        assert_eq!(
            client.send_data(id, b"x").unwrap(),
            SendOutcome::Blocked,
            "发送窗口耗尽必须阻塞"
        );

        let events = pump(&mut client, &mut server);
        let received: Vec<u8> = events
            .iter()
            .filter_map(|event| match event {
                MuxEvent::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(received, b"12345678");

        // 服务端在消耗过半窗口后发出 WINDOW_UPDATE
        let updates = pump(&mut server, &mut client);
        assert!(
            updates
                .iter()
                .any(|event| matches!(event, MuxEvent::WindowUpdated { .. }))
        );
        assert_eq!(client.send_data(id, b"abcd").unwrap(), SendOutcome::Sent(4));
    }

    #[test]
    fn server_rejects_stream_over_limit_with_reset() {
        let client_config = MuxConfig {
            initial_window: 1024,
            max_frame_payload: 256,
            max_streams: 4,
        };
        let server_config = MuxConfig {
            initial_window: 1024,
            max_frame_payload: 256,
            max_streams: 1,
        };
        let mut client = MuxEngine::new(tid(), Role::Client, client_config);
        let mut server = MuxEngine::new(tid(), Role::Server, server_config);
        let first = client.open_stream().unwrap();
        let second = client.open_stream().unwrap();
        let events = pump(&mut client, &mut server);
        assert!(events.contains(&MuxEvent::StreamOpened { stream_id: first }));
        assert!(events.contains(&MuxEvent::StreamRejected { stream_id: second }));
        assert!(server.has_stream(first));
        assert!(!server.has_stream(second));
        let reset_events = pump(&mut server, &mut client);
        assert!(reset_events.contains(&MuxEvent::Reset { stream_id: second }));
        assert!(!client.has_stream(second));
    }

    #[test]
    fn reset_stream_removes_state_on_both_sides() {
        let (mut client, mut server) = pair(MuxConfig::default());
        let id = open_and_handshake(&mut client, &mut server);
        client.reset_stream(id).unwrap();
        assert!(!client.has_stream(id));
        let events = pump(&mut client, &mut server);
        assert!(events.contains(&MuxEvent::Reset { stream_id: id }));
        assert_eq!(server.stream_count(), 0, "目标端不应残留已重置流");
        // 迟到数据被静默丢弃
        let late = Frame::new(tid(), FrameType::Data, id, 5, b"late".to_vec());
        assert!(server.ingest(late).unwrap().is_empty());
        assert_eq!(server.stream_count(), 0);
    }

    #[test]
    fn flow_control_violation_is_rejected() {
        let config = MuxConfig {
            initial_window: 4,
            max_frame_payload: 8,
            max_streams: 2,
        };
        let (mut client, mut server) = pair(config);
        let id = open_and_handshake(&mut client, &mut server);
        // 绕过本端窗口检查，直接构造一条超出接收窗口的帧
        let frame = Frame::new(tid(), FrameType::Data, id, 1, vec![1u8; 8]);
        let error = server.ingest(frame).unwrap_err();
        assert!(
            matches!(error, MuxError::FlowControlViolation(_)),
            "{error}"
        );
    }

    #[test]
    fn heartbeat_and_role_guards() {
        let (mut client, mut server) = pair(MuxConfig::default());
        client.emit_heartbeat();
        let events = pump(&mut client, &mut server);
        assert_eq!(events, vec![MuxEvent::Heartbeat]);
        assert!(matches!(
            server.open_stream().unwrap_err(),
            MuxError::InvalidRole(_)
        ));
        let wrong_id = Frame::new(*b"otherID!", FrameType::Heartbeat, 0, 0, Vec::new());
        assert_eq!(
            server.ingest(wrong_id).unwrap_err(),
            MuxError::TunnelMismatch
        );
    }
}
