//! P5 隧道复用帧（加密信封内的紧凑二进制帧）。
//!
//! 固定 24 字节头 + 载荷：
//! `version(1) | type(1) | flags(1) | reserved(1) | tunnel_id(8) |
//!  stream_id(4) | seq(4) | payload_len(4)`，整数字段均为大端。
//!
//! `tunnel_id` 让同一条底层载体上可以区分/隔离隧道实例；`stream_id` 区分逻辑流；
//! `seq` 为流内递增序号；`payload_len` 上限 64 KiB（防恶意/损坏帧撑爆内存）。

use serde::{Deserialize, Serialize};

pub const FRAME_VERSION: u8 = 1;
pub const FRAME_HEADER_LEN: usize = 24;
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
/// OPEN 帧在 4 字节初始窗口之后可附带的目标地址上限（`host:port`）。
pub const MAX_OPEN_TARGET_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameType {
    /// 客户端发起逻辑流；载荷为 4 字节初始接收窗口（可空 = 用默认）。
    Open,
    /// 服务端确认逻辑流；载荷为服务端初始接收窗口。
    OpenOk,
    /// 流数据。
    Data,
    /// 窗口更新；载荷为 4 字节增量。
    WindowUpdate,
    /// 半关闭（FIN）：本端不再发送数据。
    HalfClose,
    /// 异常重置（RST）。
    Reset,
    /// 心跳（stream_id=0，无载荷）。
    Heartbeat,
}

impl FrameType {
    pub fn code(self) -> u8 {
        match self {
            FrameType::Open => 1,
            FrameType::OpenOk => 2,
            FrameType::Data => 3,
            FrameType::WindowUpdate => 4,
            FrameType::HalfClose => 5,
            FrameType::Reset => 6,
            FrameType::Heartbeat => 7,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(FrameType::Open),
            2 => Some(FrameType::OpenOk),
            3 => Some(FrameType::Data),
            4 => Some(FrameType::WindowUpdate),
            5 => Some(FrameType::HalfClose),
            6 => Some(FrameType::Reset),
            7 => Some(FrameType::Heartbeat),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub tunnel_id: [u8; 8],
    pub frame_type: FrameType,
    pub stream_id: u32,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(
        tunnel_id: [u8; 8],
        frame_type: FrameType,
        stream_id: u32,
        seq: u32,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            tunnel_id,
            frame_type,
            stream_id,
            seq,
            payload,
        }
    }

    pub fn window_update(tunnel_id: [u8; 8], stream_id: u32, seq: u32, delta: u32) -> Self {
        Self::new(
            tunnel_id,
            FrameType::WindowUpdate,
            stream_id,
            seq,
            delta.to_be_bytes().to_vec(),
        )
    }

    fn validate_payload(&self) -> Result<(), String> {
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(format!(
                "帧载荷过大：{}（上限 {MAX_FRAME_PAYLOAD}）",
                self.payload.len()
            ));
        }
        match self.frame_type {
            FrameType::Data => {}
            FrameType::WindowUpdate => {
                if self.payload.len() != 4 {
                    return Err("WINDOW_UPDATE 载荷必须为 4 字节".to_string());
                }
                if self.window_delta()? == 0 {
                    return Err("WINDOW_UPDATE 增量不能为 0".to_string());
                }
            }
            FrameType::Open => {
                if !self.payload.is_empty() {
                    if self.payload.len() < 4 {
                        return Err(
                            "OPEN 帧载荷必须为空，或 4 字节初始窗口 + 可选目标地址".to_string()
                        );
                    }
                    if self.payload.len() > 4 + MAX_OPEN_TARGET_LEN {
                        return Err(format!(
                            "OPEN 帧目标地址过长（上限 {MAX_OPEN_TARGET_LEN} 字节）"
                        ));
                    }
                    if self.payload.len() > 4 {
                        let target = std::str::from_utf8(&self.payload[4..])
                            .map_err(|_| "OPEN 帧目标地址不是合法 UTF-8".to_string())?;
                        if target.is_empty()
                            || target
                                .chars()
                                .any(|ch| ch.is_whitespace() || ch.is_control())
                        {
                            return Err("OPEN 帧目标地址为空或含非法字符".to_string());
                        }
                    }
                }
            }
            FrameType::OpenOk => {
                if !self.payload.is_empty() && self.payload.len() != 4 {
                    return Err("OpenOk 帧载荷必须为空或 4 字节初始窗口".to_string());
                }
            }
            FrameType::HalfClose | FrameType::Reset | FrameType::Heartbeat => {
                if !self.payload.is_empty() {
                    return Err(format!("{:?} 帧不应携带载荷", self.frame_type));
                }
            }
        }
        Ok(())
    }

    /// 解析 Open / OpenOk 的初始窗口（OPEN 帧允许窗口之后附带目标地址）。
    pub fn window_hint(&self, fallback: u32) -> Result<u32, String> {
        if self.payload.is_empty() {
            Ok(fallback)
        } else if self.payload.len() >= 4 {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&self.payload[..4]);
            Ok(u32::from_be_bytes(bytes))
        } else {
            Err("窗口提示载荷必须为 4 字节".to_string())
        }
    }

    /// OPEN 帧携带的可选目标地址（`host:port`，位于 4 字节初始窗口之后）。
    pub fn open_target(&self) -> Result<Option<String>, String> {
        if self.frame_type != FrameType::Open || self.payload.len() <= 4 {
            return Ok(None);
        }
        let target = std::str::from_utf8(&self.payload[4..])
            .map_err(|_| "OPEN 帧目标地址不是合法 UTF-8".to_string())?;
        if target.is_empty()
            || target
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err("OPEN 帧目标地址为空或含非法字符".to_string());
        }
        Ok(Some(target.to_string()))
    }

    pub fn window_delta(&self) -> Result<u32, String> {
        if self.payload.len() != 4 {
            return Err("WINDOW_UPDATE 载荷必须为 4 字节".to_string());
        }
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.payload);
        Ok(u32::from_be_bytes(bytes))
    }

    /// 编码为一条完整帧（头 + 载荷）。
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate_payload()?;
        let mut bytes = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        bytes.push(FRAME_VERSION);
        bytes.push(self.frame_type.code());
        bytes.push(0); // flags：预留给优先级/压缩等扩展
        bytes.push(0); // reserved：必须为 0
        bytes.extend_from_slice(&self.tunnel_id);
        bytes.extend_from_slice(&self.stream_id.to_be_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    /// 解码一条完整帧（必须恰好是一条帧的字节）。
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err("帧长度不足（< 24 字节）".to_string());
        }
        if bytes[0] != FRAME_VERSION {
            return Err(format!("不支持的帧版本：{}", bytes[0]));
        }
        let frame_type =
            FrameType::from_code(bytes[1]).ok_or_else(|| format!("未知帧类型：{}", bytes[1]))?;
        if bytes[2] != 0 || bytes[3] != 0 {
            return Err("flags / reserved 字段必须为 0".to_string());
        }
        let mut tunnel_id = [0u8; 8];
        tunnel_id.copy_from_slice(&bytes[4..12]);
        let stream_id = u32::from_be_bytes(
            bytes[12..16]
                .try_into()
                .map_err(|_| "stream_id 解析失败".to_string())?,
        );
        let seq = u32::from_be_bytes(
            bytes[16..20]
                .try_into()
                .map_err(|_| "seq 解析失败".to_string())?,
        );
        let payload_len = u32::from_be_bytes(
            bytes[20..24]
                .try_into()
                .map_err(|_| "payload_len 解析失败".to_string())?,
        ) as usize;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(format!(
                "帧载荷过大：{payload_len}（上限 {MAX_FRAME_PAYLOAD}）"
            ));
        }
        if bytes.len() != FRAME_HEADER_LEN + payload_len {
            return Err(format!(
                "帧长度不匹配：头声明 {payload_len}，实际 {}",
                bytes.len().saturating_sub(FRAME_HEADER_LEN)
            ));
        }
        let frame = Frame {
            tunnel_id,
            frame_type,
            stream_id,
            seq,
            payload: bytes[FRAME_HEADER_LEN..].to_vec(),
        };
        frame.validate_payload()?;
        Ok(frame)
    }
}

/// 从流式读取源读出一条帧（用于载体按长度前缀分帧）。
pub fn read_frame(reader: &mut impl std::io::Read) -> std::io::Result<Option<Frame>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0usize;
    while read < FRAME_HEADER_LEN {
        let count = reader.read(&mut header[read..])?;
        if count == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "帧头不完整",
            ));
        }
        read += count;
    }
    let payload_len = u32::from_be_bytes([header[20], header[21], header[22], header[23]]) as usize;
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "帧载荷超过上限",
        ));
    }
    let mut bytes = Vec::with_capacity(FRAME_HEADER_LEN + payload_len);
    bytes.extend_from_slice(&header);
    bytes.resize(FRAME_HEADER_LEN + payload_len, 0);
    reader.read_exact(&mut bytes[FRAME_HEADER_LEN..])?;
    let frame = Frame::decode(&bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok(Some(frame))
}

/// 向流式写入目标写出一条帧。
pub fn write_frame(writer: &mut impl std::io::Write, frame: &Frame) -> std::io::Result<()> {
    let bytes = frame
        .encode()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    writer.write_all(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tid() -> [u8; 8] {
        *b"tunnel01"
    }

    #[test]
    fn all_frame_types_round_trip() {
        let frames = vec![
            Frame::new(
                tid(),
                FrameType::Open,
                1,
                0,
                65_536u32.to_be_bytes().to_vec(),
            ),
            Frame::new(
                tid(),
                FrameType::OpenOk,
                1,
                0,
                65_536u32.to_be_bytes().to_vec(),
            ),
            Frame::new(tid(), FrameType::Data, 1, 3, b"hello".to_vec()),
            Frame::window_update(tid(), 1, 5, 4096),
            Frame::new(tid(), FrameType::HalfClose, 1, 9, Vec::new()),
            Frame::new(tid(), FrameType::Reset, 1, 10, Vec::new()),
            Frame::new(tid(), FrameType::Heartbeat, 0, 0, Vec::new()),
        ];
        for frame in frames {
            let bytes = frame.encode().unwrap();
            assert_eq!(bytes.len(), FRAME_HEADER_LEN + frame.payload.len());
            let decoded = Frame::decode(&bytes).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn decode_rejects_malformed_frames() {
        let good = Frame::new(tid(), FrameType::Data, 1, 1, b"abc".to_vec())
            .encode()
            .unwrap();
        // 版本不对
        let mut bad = good.clone();
        bad[0] = 2;
        assert!(Frame::decode(&bad).unwrap_err().contains("版本"));
        // 未知类型
        let mut bad = good.clone();
        bad[1] = 99;
        assert!(Frame::decode(&bad).unwrap_err().contains("未知帧类型"));
        // 截断
        assert!(Frame::decode(&good[..FRAME_HEADER_LEN - 1]).is_err());
        // 尾随垃圾
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(Frame::decode(&trailing).unwrap_err().contains("长度不匹配"));
        // 头声明超上限
        let mut oversized = good.clone();
        oversized[20..24].copy_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_be_bytes());
        assert!(Frame::decode(&oversized).unwrap_err().contains("过大"));
    }

    #[test]
    fn open_frame_carries_optional_target_after_window() {
        let mut payload = 262_144u32.to_be_bytes().to_vec();
        payload.extend_from_slice(b"127.0.0.1:6379");
        let frame = Frame::new(tid(), FrameType::Open, 3, 0, payload);
        let bytes = frame.encode().unwrap();
        let decoded = Frame::decode(&bytes).unwrap();
        assert_eq!(decoded.window_hint(0).unwrap(), 262_144);
        assert_eq!(
            decoded.open_target().unwrap().as_deref(),
            Some("127.0.0.1:6379")
        );

        let bad_window = Frame::new(tid(), FrameType::Open, 3, 0, vec![1, 2, 3]);
        assert!(bad_window.encode().unwrap_err().contains("OPEN 帧载荷"));
        let mut bad_target = 262_144u32.to_be_bytes().to_vec();
        bad_target.extend_from_slice(b"host with space:80");
        assert!(
            Frame::new(tid(), FrameType::Open, 3, 0, bad_target)
                .encode()
                .is_err()
        );
        let mut too_long = 262_144u32.to_be_bytes().to_vec();
        too_long.extend(std::iter::repeat_n(b'a', MAX_OPEN_TARGET_LEN + 1));
        assert!(
            Frame::new(tid(), FrameType::Open, 3, 0, too_long)
                .encode()
                .unwrap_err()
                .contains("过长")
        );
    }

    #[test]
    fn encode_rejects_bad_payloads() {
        let bad_window = Frame::new(tid(), FrameType::WindowUpdate, 1, 1, vec![0, 0]);
        assert!(bad_window.encode().unwrap_err().contains("4 字节"));
        let zero_window = Frame::window_update(tid(), 1, 1, 0);
        assert!(zero_window.encode().unwrap_err().contains("不能为 0"));
        let bad_fin = Frame::new(tid(), FrameType::HalfClose, 1, 1, b"x".to_vec());
        assert!(bad_fin.encode().unwrap_err().contains("不应携带载荷"));
        let too_big = Frame::new(tid(), FrameType::Data, 1, 1, vec![0; MAX_FRAME_PAYLOAD + 1]);
        assert!(too_big.encode().unwrap_err().contains("过大"));
    }

    #[test]
    fn stream_read_write_round_trip() {
        let frames = vec![
            Frame::new(
                tid(),
                FrameType::Open,
                1,
                0,
                65_536u32.to_be_bytes().to_vec(),
            ),
            Frame::new(tid(), FrameType::Data, 1, 1, vec![7u8; 1024]),
            Frame::new(tid(), FrameType::HalfClose, 1, 2, Vec::new()),
        ];
        let mut buffer = Vec::new();
        for frame in &frames {
            write_frame(&mut buffer, frame).unwrap();
        }
        let mut reader = std::io::Cursor::new(buffer);
        for expected in &frames {
            let got = read_frame(&mut reader).unwrap().unwrap();
            assert_eq!(&got, expected);
        }
        assert!(read_frame(&mut reader).unwrap().is_none());
    }
}
