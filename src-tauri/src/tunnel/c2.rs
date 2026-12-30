//! P5 C2 中继 / 邮箱（Mailbox）公共类型与辅助函数。
//!
//! - 邮箱：目标侧端点维护有界环形缓冲（≤64 条、≤1MiB、单条 ≤256KiB、TTL 300s），
//!   外部操作端通过载体 HTTP `?op=c2_put/c2_get/c2_clear` 存取不透明字节块，
//!   无需内网 Beacon 与操作端同时在线（Store-and-Forward）；
//! - 中继：本地透明 TCP 转发器（`socks5::TransparentTcpRelay`）把固定内网目标
//!   经隧道逻辑流双向桥接，作为入站 C2 网关（Passthrough）。

/// C2 邮箱单条消息上限（字节）。
pub const MAX_C2_MESSAGE_BYTES: usize = 262_144;
/// C2 邮箱条目上限（与端点 PHP 实现一致）。
pub const MAX_C2_MAILBOX_MESSAGES: usize = 64;
/// 默认单次拉取条数。
pub const DEFAULT_C2_POLL_LIMIT: u32 = 16;

/// 邮箱中的一条不透明消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C2MailboxMessage {
    pub id: u64,
    pub data: Vec<u8>,
}

/// 一次邮箱拉取结果；`next_id` 为已收到的最大 id（没有新消息时保持传入的 after_id）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C2MailboxBatch {
    pub messages: Vec<C2MailboxMessage>,
    pub next_id: u64,
}

/// 解析 `host:port`（支持 `[ipv6]:port`），并校验 host/端口。
pub fn parse_host_port(target: &str) -> Result<(String, u16), String> {
    let target = target.trim();
    if target.is_empty()
        || target
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("目标地址不合法（应为 host:port）".to_string());
    }
    let (host, port_text) = if let Some(rest) = target.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "IPv6 目标地址缺少 ]".to_string())?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port_text = after
            .strip_prefix(':')
            .ok_or_else(|| "目标地址缺少端口".to_string())?;
        (host, port_text)
    } else {
        let (host, port_text) = target
            .rsplit_once(':')
            .ok_or_else(|| "目标地址缺少端口".to_string())?;
        (host.to_string(), port_text)
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|_| format!("目标端口非法：{port_text}"))?;
    if host.is_empty() || port == 0 {
        return Err("目标地址或端口非法".to_string());
    }
    Ok((host, port))
}

/// 停止并移除绑定到指定隧道的全部 C2 中继（隧道关闭 / 过期回收时调用）。
pub fn stop_c2_relays_for_tunnel(state: &crate::AppState, tunnel_id: &str) -> usize {
    let removed: Vec<socks5::TransparentTcpRelay> = {
        let Ok(mut relays) = state.tunnel_c2.lock() else {
            return 0;
        };
        let ids: Vec<String> = relays
            .iter()
            .filter(|(_, relay)| relay.tunnel_id() == tunnel_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| relays.remove(&id))
            .collect()
    };
    let count = removed.len();
    for relay in &removed {
        relay.stop();
    }
    count
}

use super::socks5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port_and_rejects_bad_targets() {
        assert_eq!(
            parse_host_port("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(
            parse_host_port("[::1]:9000").unwrap(),
            ("::1".to_string(), 9000)
        );
        assert!(parse_host_port("").is_err());
        assert!(parse_host_port("host").is_err());
        assert!(parse_host_port("127.0.0.1:0").is_err());
        assert!(parse_host_port("127.0.0.1:99999").is_err());
        assert!(parse_host_port("a b:80").is_err());
    }
}
