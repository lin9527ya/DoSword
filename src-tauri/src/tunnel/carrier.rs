//! 载体能力探测与降级决策（docs/7 第 2 节）。
//!
//! 优先级：全双工原生流（WebSocket / HTTP2 双向流）→ 半双工分块流 →
//! 双信道拆分（上行短 POST + 下行长拉取）→ 分帧短轮询（兜底）。
//! 同时根据探测到的空闲断连阈值计算心跳间隔、根据单请求体上限计算单帧上限。

use serde::{Deserialize, Serialize};

use super::frame::FRAME_HEADER_LEN;

pub const DEFAULT_HEARTBEAT_SECS: u64 = 20;
pub const MIN_HEARTBEAT_SECS: u64 = 5;
pub const MAX_HEARTBEAT_SECS: u64 = 60;
pub const MIN_CARRIER_FRAME_BYTES: usize = 1024;
pub const MAX_CARRIER_FRAME_BYTES: usize = 64 * 1024;
pub const DEFAULT_CARRIER_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierMode {
    FullDuplex,
    HalfDuplexChunked,
    DualChannel,
    ShortPoll,
}

impl CarrierMode {
    pub fn label(self) -> &'static str {
        match self {
            CarrierMode::FullDuplex => "full_duplex",
            CarrierMode::HalfDuplexChunked => "half_duplex_chunked",
            CarrierMode::DualChannel => "dual_channel",
            CarrierMode::ShortPoll => "short_poll",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CarrierProbe {
    /// WebSocket Upgrade 或 HTTP/2 双向流可用。
    pub upgrade_supported: bool,
    /// 分块响应可以实时 flush（反代未强制缓冲）。
    pub chunked_response_flush: bool,
    /// 请求体可流式发送（上行独立短 POST 流）。
    pub request_streaming: bool,
    /// 探测到中间层缓冲（Nginx proxy_buffering 等）。
    pub buffering_detected: bool,
    /// 空闲断连阈值（秒）；未知为 None。
    pub max_idle_secs: Option<u64>,
    /// 单请求体上限（字节）；未知为 None。
    pub max_request_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierDecision {
    pub mode: CarrierMode,
    pub reason: String,
    pub heartbeat_secs: u64,
    pub max_frame_bytes: usize,
}

/// 根据载体探测结果选择传输模式与参数。
pub fn select_carrier(probe: &CarrierProbe) -> CarrierDecision {
    let (mode, reason) = if probe.upgrade_supported {
        (
            CarrierMode::FullDuplex,
            "WebSocket / HTTP2 双向流可用：使用全双工原生流",
        )
    } else if probe.request_streaming && probe.chunked_response_flush && !probe.buffering_detected {
        (
            CarrierMode::HalfDuplexChunked,
            "请求体可流式发送且分块响应可实时 flush：使用半双工分块流",
        )
    } else if probe.request_streaming || !probe.buffering_detected {
        (
            CarrierMode::DualChannel,
            "无法全/半双工：拆成上行短 POST + 下行长拉取双信道",
        )
    } else {
        (
            CarrierMode::ShortPoll,
            "中间层强制缓冲且无流式能力：降级为分帧短轮询",
        )
    };
    let heartbeat_secs = match probe.max_idle_secs {
        Some(idle) if idle > 0 => (idle / 2).clamp(MIN_HEARTBEAT_SECS, MAX_HEARTBEAT_SECS),
        _ => DEFAULT_HEARTBEAT_SECS,
    };
    let max_frame_bytes = match probe.max_request_bytes {
        Some(limit) if limit > 0 => ((limit as usize).saturating_sub(FRAME_HEADER_LEN))
            .clamp(MIN_CARRIER_FRAME_BYTES, MAX_CARRIER_FRAME_BYTES),
        _ => DEFAULT_CARRIER_FRAME_BYTES,
    };
    CarrierDecision {
        mode,
        reason: reason.to_string(),
        heartbeat_secs,
        max_frame_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_fallback_order_is_respected() {
        let full = CarrierProbe {
            upgrade_supported: true,
            ..CarrierProbe::default()
        };
        assert_eq!(select_carrier(&full).mode, CarrierMode::FullDuplex);

        let half = CarrierProbe {
            request_streaming: true,
            chunked_response_flush: true,
            ..CarrierProbe::default()
        };
        assert_eq!(select_carrier(&half).mode, CarrierMode::HalfDuplexChunked);

        let response_only = CarrierProbe {
            chunked_response_flush: true,
            ..CarrierProbe::default()
        };
        assert_eq!(
            select_carrier(&response_only).mode,
            CarrierMode::DualChannel,
            "仅响应可流式 flush 而请求体不可流式时仍走双信道"
        );

        let dual = CarrierProbe {
            request_streaming: true,
            buffering_detected: true,
            ..CarrierProbe::default()
        };
        assert_eq!(select_carrier(&dual).mode, CarrierMode::DualChannel);

        let poll = CarrierProbe {
            buffering_detected: true,
            ..CarrierProbe::default()
        };
        assert_eq!(select_carrier(&poll).mode, CarrierMode::ShortPoll);
    }

    #[test]
    fn heartbeat_and_frame_size_are_clamped() {
        let unknown = select_carrier(&CarrierProbe::default());
        assert_eq!(unknown.heartbeat_secs, DEFAULT_HEARTBEAT_SECS);
        assert_eq!(unknown.max_frame_bytes, DEFAULT_CARRIER_FRAME_BYTES);

        let short_idle = select_carrier(&CarrierProbe {
            max_idle_secs: Some(10),
            ..CarrierProbe::default()
        });
        assert_eq!(short_idle.heartbeat_secs, 5);
        let long_idle = select_carrier(&CarrierProbe {
            max_idle_secs: Some(1000),
            ..CarrierProbe::default()
        });
        assert_eq!(long_idle.heartbeat_secs, 60);

        let small_body = select_carrier(&CarrierProbe {
            max_request_bytes: Some(512),
            ..CarrierProbe::default()
        });
        assert_eq!(small_body.max_frame_bytes, MIN_CARRIER_FRAME_BYTES);
        let huge_body = select_carrier(&CarrierProbe {
            max_request_bytes: Some(10 * 1024 * 1024),
            ..CarrierProbe::default()
        });
        assert_eq!(huge_body.max_frame_bytes, MAX_CARRIER_FRAME_BYTES);
        let explicit = select_carrier(&CarrierProbe {
            max_request_bytes: Some(8192),
            ..CarrierProbe::default()
        });
        assert_eq!(explicit.max_frame_bytes, 8192 - FRAME_HEADER_LEN);
    }
}
