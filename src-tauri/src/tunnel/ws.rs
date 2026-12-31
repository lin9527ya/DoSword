//! WebSocket FullDuplex 隧道载体客户端（RFC 6455，同步实现）。
//!
//! 与 `PhpCarrierClient` 的 DualChannel 共用同一套 DoSword 隧道帧：每条 WebSocket
//! 二进制消息承载一批完整帧字节（`push_frames` 一批 / 服务端多帧合并），
//! 接收方向由独立 I/O 线程持续读取并分发到通道，发送方向通过通道异步写入，
//! 适合全双工并发收发；支持 `ws://` 与 `wss://`（TLS 校验遵循 `AppSettings.tls_verify`，
//! 开启严格校验时可通过 `AppSettings.tls_ca_file` 追加私有 CA）。

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine;
use dosword_sdk::domain::AppSettings;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};

use super::frame::{Frame, read_frame};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const IO_READ_TIMEOUT_MS: u64 = 20;

/// 上游 HTTP 代理（`CONNECT` 隧道）配置。
#[derive(Debug, Clone)]
pub(super) struct HttpProxyConfig {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) authorization: Option<String>,
}

/// 上游 SOCKS5 代理配置。
#[derive(Debug, Clone)]
pub(super) struct Socks5ProxyConfig {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) username: Option<String>,
    pub(super) password: Option<String>,
}

/// 原始 TCP/TLS 连接支持的上游代理类型。
#[derive(Debug, Clone)]
pub(super) enum ProxyConfig {
    Http(HttpProxyConfig),
    Socks5(Socks5ProxyConfig),
}

/// WebSocket 连接配置（从 `AppSettings` 提取，避免克隆整个设置）。
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub tls_verify: bool,
    pub tls_ca_file: Option<String>,
    pub timeout: Duration,
    /// 上游代理（`http://` 走 CONNECT；`socks5://` / `socks5h://` 走 SOCKS5；
    /// 其它方案回退 HTTP 载体）。
    pub(super) proxy: Option<ProxyConfig>,
    /// 是否允许 WebSocket / HTTP 分块双向流；配置了不支持的代理方案时为 false。
    pub allowed: bool,
}

fn parse_http_proxy(url: &url::Url) -> Option<HttpProxyConfig> {
    let host = url.host_str()?.to_string();
    let port = url.port().unwrap_or(80);
    let username = url.username();
    let password = url.password().unwrap_or("");
    let authorization = if !username.is_empty() || url.password().is_some() {
        let credentials = format!("{username}:{password}");
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
        ))
    } else {
        None
    };
    Some(HttpProxyConfig {
        host,
        port,
        authorization,
    })
}

fn parse_socks5_proxy(url: &url::Url) -> Option<Socks5ProxyConfig> {
    let host = url.host_str()?.to_string();
    let port = url.port().unwrap_or(1080);
    let has_username = !url.username().is_empty();
    let username = if has_username {
        Some(url.username().to_string())
    } else {
        None
    };
    let password = if has_username {
        Some(url.password().unwrap_or("").to_string())
    } else {
        None
    };
    Some(Socks5ProxyConfig {
        host,
        port,
        username,
        password,
    })
}

fn parse_proxy(raw: &str) -> Option<ProxyConfig> {
    let text = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let url = url::Url::parse(&text).ok()?;
    match url.scheme() {
        "http" => Some(ProxyConfig::Http(parse_http_proxy(&url)?)),
        "socks5" | "socks5h" => Some(ProxyConfig::Socks5(parse_socks5_proxy(&url)?)),
        _ => None,
    }
}

impl WsConfig {
    pub fn from_settings(settings: &AppSettings) -> Self {
        let proxy_raw = settings
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let mut allowed = true;
        let proxy = match proxy_raw {
            None => None,
            Some(raw) => match parse_proxy(raw) {
                Some(proxy) => Some(proxy),
                None => {
                    // 不支持的代理方案（如 https:// 代理本身）回退 HTTP 载体。
                    allowed = false;
                    None
                }
            },
        };
        Self {
            tls_verify: settings.tls_verify,
            tls_ca_file: settings
                .tls_ca_file
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            timeout: Duration::from_secs(settings.default_timeout_secs.clamp(1, 30)),
            proxy,
            allowed,
        }
    }
}

/// 计算 RFC 6455 `Sec-WebSocket-Accept`（纯 Rust SHA-1，避免额外依赖）。
fn ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// 精简 SHA-1（仅用于 WebSocket 握手 accept 计算）。
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Debug)]
struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) enum WsStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl WsStream {
    pub(super) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_read_timeout(timeout),
            Self::Tls(stream) => stream.sock.set_read_timeout(timeout),
        }
    }
}

impl Read for WsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for WsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

pub(super) fn build_tls_config(config: &WsConfig) -> Result<ClientConfig, String> {
    let builder = ClientConfig::builder();
    if config.tls_verify {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = config.tls_ca_file.as_deref() {
            let ders = crate::protocol::transport::load_ca_pem_file(path)?;
            let certs = ders
                .into_iter()
                .map(CertificateDer::from)
                .collect::<Vec<_>>();
            let (added, ignored) = roots.add_parsable_certificates(certs);
            if added == 0 || ignored > 0 {
                return Err(format!(
                    "TLS CA 文件包含无效证书（可用 {added} 个，忽略 {ignored} 个）：{path}"
                ));
            }
        }
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    } else {
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth())
    }
}

pub(super) fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("WebSocket 解析地址失败（{host}:{port}）：{error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("WebSocket 目标无可用地址：{host}:{port}"));
    }
    let mut last_error = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    Err(format!("WebSocket 连接 {host}:{port} 失败：{last_error}"))
}

fn connect_http_proxy(
    proxy: &HttpProxyConfig,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = connect_tcp(&proxy.host, proxy.port, timeout).map_err(|error| {
        format!(
            "连接上游 HTTP 代理 {}:{} 失败：{error}",
            proxy.host, proxy.port
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = &proxy.authorization {
        request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("上游代理 CONNECT 请求发送失败：{error}"))?;
    stream
        .flush()
        .map_err(|error| format!("上游代理 CONNECT 请求发送失败：{error}"))?;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < MAX_HANDSHAKE_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => return Err("上游代理 CONNECT 握手期间连接被关闭".to_string()),
            Ok(_) => {
                response.push(byte[0]);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err("上游代理 CONNECT 握手超时".to_string());
            }
            Err(error) => return Err(format!("上游代理 CONNECT 握手读取失败：{error}")),
        }
    }
    if !response.ends_with(b"\r\n\r\n") {
        return Err("上游代理 CONNECT 响应头过长或不完整".to_string());
    }
    let text = String::from_utf8_lossy(&response);
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(format!("上游代理 CONNECT 被拒绝：{status}"));
    }
    Ok(stream)
}

fn connect_socks5_proxy(
    proxy: &Socks5ProxyConfig,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = connect_tcp(&proxy.host, proxy.port, timeout).map_err(|error| {
        format!(
            "连接上游 SOCKS5 代理 {}:{} 失败：{error}",
            proxy.host, proxy.port
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let methods: Vec<u8> = if proxy.username.is_some() {
        vec![0x00, 0x02]
    } else {
        vec![0x00]
    };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(&methods);
    stream
        .write_all(&greeting)
        .map_err(|error| format!("SOCKS5 代理握手发送失败：{error}"))?;
    stream
        .flush()
        .map_err(|error| format!("SOCKS5 代理握手发送失败：{error}"))?;
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .map_err(|error| format!("SOCKS5 代理握手读取失败：{error}"))?;
    if choice[0] != 0x05 {
        return Err(format!("SOCKS5 代理响应版本非法：0x{:02x}", choice[0]));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let (Some(username), Some(password)) =
                (proxy.username.as_ref(), proxy.password.as_ref())
            else {
                return Err("SOCKS5 代理要求用户名密码认证，但未配置凭据".to_string());
            };
            let user = username.as_bytes();
            let pass = password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 代理用户名或密码过长".to_string());
            }
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .map_err(|error| format!("SOCKS5 认证发送失败：{error}"))?;
            stream
                .flush()
                .map_err(|error| format!("SOCKS5 认证发送失败：{error}"))?;
            let mut status = [0u8; 2];
            stream
                .read_exact(&mut status)
                .map_err(|error| format!("SOCKS5 认证响应读取失败：{error}"))?;
            if status[0] != 0x01 || status[1] != 0x00 {
                return Err("SOCKS5 代理用户名密码认证失败".to_string());
            }
        }
        0xff => return Err("SOCKS5 代理拒绝所有认证方式".to_string()),
        other => return Err(format!("SOCKS5 代理选择不支持的认证方式：0x{other:02x}")),
    }
    let mut request = vec![0x05, 0x01, 0x00];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err("SOCKS5 目标域名长度非法".to_string());
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|error| format!("SOCKS5 CONNECT 请求发送失败：{error}"))?;
    stream
        .flush()
        .map_err(|error| format!("SOCKS5 CONNECT 请求发送失败：{error}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|error| format!("SOCKS5 CONNECT 响应读取失败：{error}"))?;
    if head[0] != 0x05 {
        return Err(format!("SOCKS5 CONNECT 响应版本非法：0x{:02x}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT 被拒绝（rep=0x{:02x}）", head[1]));
    }
    let addr_len = match head[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|error| format!("SOCKS5 地址长度读取失败：{error}"))?;
            len[0] as usize
        }
        other => return Err(format!("SOCKS5 响应地址类型非法：0x{other:02x}")),
    };
    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .map_err(|error| format!("SOCKS5 响应地址读取失败：{error}"))?;
    Ok(stream)
}

/// 建立到目标的 TCP 连接（直连或经上游 HTTP CONNECT / SOCKS5 代理隧道）。
pub(super) fn connect_target(
    host: &str,
    port: u16,
    config: &WsConfig,
) -> Result<TcpStream, String> {
    match config.proxy.as_ref() {
        Some(ProxyConfig::Http(proxy)) => connect_http_proxy(proxy, host, port, config.timeout),
        Some(ProxyConfig::Socks5(proxy)) => connect_socks5_proxy(proxy, host, port, config.timeout),
        None => connect_tcp(host, port, config.timeout),
    }
}

fn write_ws_client_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0f));
    let length = payload.len();
    if length < 126 {
        header.push(0x80 | length as u8);
    } else if length <= u16::MAX as usize {
        header.push(0x80 | 126);
        header.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(length as u64).to_be_bytes());
    }
    let uuid = uuid::Uuid::new_v4();
    let mask = &uuid.as_bytes()[..4];
    header.extend_from_slice(mask);
    let mut masked = Vec::with_capacity(length);
    for (index, byte) in payload.iter().enumerate() {
        masked.push(byte ^ mask[index % 4]);
    }
    writer.write_all(&header)?;
    writer.write_all(&masked)?;
    writer.flush()
}

struct ExtractedFrames {
    messages: Vec<Vec<u8>>,
    controls: Vec<(u8, Vec<u8>)>,
    close: bool,
}

/// 从服务端到客户端的 WS 字节流中提取完整二进制消息与控制帧（服务端帧不应带掩码）。
fn extract_ws_frames(
    buf: &mut Vec<u8>,
    frag: &mut Vec<u8>,
    frag_active: &mut bool,
) -> Result<ExtractedFrames, String> {
    let mut messages = Vec::new();
    let mut controls = Vec::new();
    let mut close = false;
    let mut offset = 0usize;
    while buf.len().saturating_sub(offset) >= 2 {
        let first = buf[offset];
        let second = buf[offset + 1];
        let fin = (first & 0x80) != 0;
        let opcode = first & 0x0f;
        if (second & 0x80) != 0 {
            return Err("服务端 WebSocket 帧不应携带掩码".to_string());
        }
        let mut header_len = 2usize;
        let length = match second & 0x7f {
            126 => {
                if buf.len() - offset < 4 {
                    break;
                }
                header_len = 4;
                u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize
            }
            127 => {
                if buf.len() - offset < 10 {
                    break;
                }
                header_len = 10;
                let raw = u64::from_be_bytes(
                    buf[offset + 2..offset + 10]
                        .try_into()
                        .map_err(|_| "WebSocket 长度解析失败".to_string())?,
                );
                usize::try_from(raw).map_err(|_| "WebSocket 帧长度超出寻址范围".to_string())?
            }
            other => other as usize,
        };
        if length > MAX_WS_MESSAGE_BYTES {
            return Err(format!("WebSocket 消息过大：{length}"));
        }
        let total = header_len + length;
        if buf.len() - offset < total {
            break;
        }
        let payload = buf[offset + header_len..offset + total].to_vec();
        offset += total;
        match opcode {
            0x0 => {
                if !*frag_active {
                    return Err("收到孤立 WebSocket continuation 帧".to_string());
                }
                if frag.len() + payload.len() > MAX_WS_MESSAGE_BYTES {
                    return Err("WebSocket 分片消息过大".to_string());
                }
                frag.extend_from_slice(&payload);
                if fin {
                    messages.push(std::mem::take(frag));
                    *frag_active = false;
                }
            }
            0x2 => {
                if *frag_active {
                    return Err("WebSocket 分片未结束时收到新的二进制帧".to_string());
                }
                if fin {
                    messages.push(payload);
                } else {
                    *frag = payload;
                    *frag_active = true;
                }
            }
            0x1 => return Err("WebSocket 收到非二进制文本帧".to_string()),
            0x8 => {
                close = true;
                controls.push((0x8, payload));
            }
            0x9 => controls.push((0xA, payload)),
            0xA => {}
            other => return Err(format!("未知 WebSocket 操作码：0x{other:x}")),
        }
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    Ok(ExtractedFrames {
        messages,
        controls,
        close,
    })
}

fn consume_ws_bytes(
    stream: &mut WsStream,
    data: &[u8],
    read_buf: &mut Vec<u8>,
    frag: &mut Vec<u8>,
    frag_active: &mut bool,
    inbound: &Sender<Vec<u8>>,
) -> Result<bool, ()> {
    read_buf.extend_from_slice(data);
    let extracted = extract_ws_frames(read_buf, frag, frag_active).map_err(|_| ())?;
    for (opcode, payload) in extracted.controls {
        if write_ws_client_frame(stream, opcode, &payload).is_err() {
            return Err(());
        }
    }
    for message in extracted.messages {
        if inbound.send(message).is_err() {
            return Err(());
        }
    }
    if extracted.close {
        let _ = write_ws_client_frame(stream, 0x8, &[]);
        return Ok(true);
    }
    Ok(false)
}

fn io_loop(
    mut stream: WsStream,
    outbound: Receiver<Vec<u8>>,
    inbound: Sender<Vec<u8>>,
    swap: Receiver<(WsStream, Sender<()>)>,
    swapping: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(IO_READ_TIMEOUT_MS)));
    let mut read_buf: Vec<u8> = Vec::new();
    let mut frag: Vec<u8> = Vec::new();
    let mut frag_active = false;
    let mut tmp = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        while let Ok((next, ack)) = swap.try_recv() {
            // 切换前短暂排空旧连接中已到达的完整帧，避免服务端切换瞬间的下行丢失。
            let _ = stream.set_read_timeout(Some(Duration::from_millis(2)));
            for _ in 0..4 {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(count) => {
                        if consume_ws_bytes(
                            &mut stream,
                            &tmp[..count],
                            &mut read_buf,
                            &mut frag,
                            &mut frag_active,
                            &inbound,
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
            let _ = next.set_read_timeout(Some(Duration::from_millis(IO_READ_TIMEOUT_MS)));
            stream = next;
            swapping.store(false, Ordering::SeqCst);
            let _ = ack.send(());
        }
        if !swapping.load(Ordering::Relaxed) {
            loop {
                match outbound.try_recv() {
                    Ok(payload) => {
                        if write_ws_client_frame(&mut stream, 0x2, &payload).is_err() {
                            closed.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                closed.store(true, Ordering::SeqCst);
                return;
            }
            Ok(count) => {
                match consume_ws_bytes(
                    &mut stream,
                    &tmp[..count],
                    &mut read_buf,
                    &mut frag,
                    &mut frag_active,
                    &inbound,
                ) {
                    Ok(true) => {
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
                    Ok(false) => {}
                    Err(()) => {
                        let _ = write_ws_client_frame(&mut stream, 0x8, &[]);
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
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
                closed.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
    let _ = write_ws_client_frame(&mut stream, 0x8, &[]);
    closed.store(true, Ordering::SeqCst);
}

fn connect_ws_stream(
    endpoint_url: &str,
    token: &str,
    config: &WsConfig,
    affinity: &super::lb::LbAffinity,
) -> Result<WsStream, String> {
    if !config.allowed {
        return Err(
            "配置了不受支持的上游代理（仅 http:// 代理 CONNECT 支持 WebSocket）".to_string(),
        );
    }
    let mut url = url::Url::parse(endpoint_url)
        .map_err(|error| format!("WebSocket 端点 URL 非法：{error}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    let secure = match scheme.as_str() {
        "http" | "ws" => false,
        "https" | "wss" => true,
        other => return Err(format!("WebSocket 不支持的 URL scheme：{other}")),
    };
    let host = url
        .host_str()
        .ok_or_else(|| "WebSocket 端点缺少主机名".to_string())?
        .to_string();
    let port = url.port().unwrap_or(if secure { 443 } else { 80 });
    url.set_query(None);
    url.set_fragment(None);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("op", "ws");
    }
    let path = url.path().to_string();
    let query = url.query().unwrap_or("").to_string();
    let target = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
    let connect_host = host.trim_start_matches('[').trim_end_matches(']');
    let tcp = connect_target(connect_host, port, config)?;
    let _ = tcp.set_read_timeout(Some(config.timeout));
    let _ = tcp.set_write_timeout(Some(config.timeout));
    let mut stream = if secure {
        let tls_config = build_tls_config(config)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("WebSocket TLS SNI 主机名非法：{host}"))?;
        let connection = ClientConnection::new(Arc::new(tls_config), server_name)
            .map_err(|error| format!("WebSocket TLS 初始化失败：{error}"))?;
        WsStream::Tls(Box::new(StreamOwned::new(connection, tcp)))
    } else {
        WsStream::Plain(tcp)
    };
    let key = base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes());
    let host_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut extra_headers = String::new();
    for (name, value) in affinity.header_pairs() {
        extra_headers.push_str(&format!("{name}: {value}\r\n"));
    }
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nX-DSW-Tunnel-Token: {token}\r\n{extra_headers}\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("WebSocket 握手请求发送失败：{error}"))?;
    stream
        .flush()
        .map_err(|error| format!("WebSocket 握手请求发送失败：{error}"))?;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < MAX_HANDSHAKE_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => return Err("WebSocket 握手期间连接被关闭".to_string()),
            Ok(_) => {
                response.push(byte[0]);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) {
                    return Err("WebSocket 握手超时".to_string());
                }
            }
            Err(error) => return Err(format!("WebSocket 握手读取失败：{error}")),
        }
    }
    if !response.ends_with(b"\r\n\r\n") {
        return Err("WebSocket 握手响应头过长或不完整".to_string());
    }
    let text = String::from_utf8_lossy(&response);
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    let header_pairs: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    if let Some(lost) = affinity.capture_pairs_checked(&header_pairs) {
        return Err(lost.as_error());
    }
    if !status.contains(" 101") {
        return Err(format!("WebSocket Upgrade 被拒绝：{status}"));
    }
    let mut accept_header: Option<String> = None;
    for (name, value) in &header_pairs {
        if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_header = Some(value.clone());
        }
    }
    let expected = ws_accept(&key);
    if accept_header.as_deref() != Some(expected.as_str()) {
        return Err("WebSocket 握手 Sec-WebSocket-Accept 校验失败".to_string());
    }
    Ok(stream)
}

/// 已建立的 WebSocket 隧道会话（线程安全，可跨线程发送/拉取）。
pub struct WsSession {
    outbound: Mutex<Sender<Vec<u8>>>,
    inbound: Mutex<Receiver<Vec<u8>>>,
    swap: Mutex<Sender<(WsStream, Sender<()>)>>,
    swapping: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    pull_stop: AtomicBool,
    connected_at: Mutex<Instant>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl WsSession {
    /// 对 `endpoint_url` 发起 RFC 6455 WebSocket Upgrade（`?op=ws`）并启动 I/O 线程。
    pub fn connect(
        endpoint_url: &str,
        token: &str,
        config: &WsConfig,
        affinity: &super::lb::LbAffinity,
    ) -> Result<Arc<Self>, String> {
        let stream = connect_ws_stream(endpoint_url, token, config, affinity)?;
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let (swap_tx, swap_rx) = mpsc::channel::<(WsStream, Sender<()>)>();
        let swapping = Arc::new(AtomicBool::new(false));
        let thread_swapping = Arc::clone(&swapping);
        let stop = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_closed = Arc::clone(&closed);
        let join = thread::spawn(move || {
            io_loop(
                stream,
                out_rx,
                in_tx,
                swap_rx,
                thread_swapping,
                thread_stop,
                thread_closed,
            )
        });
        Ok(Arc::new(Self {
            outbound: Mutex::new(out_tx),
            inbound: Mutex::new(in_rx),
            swap: Mutex::new(swap_tx),
            swapping,
            stop,
            closed,
            pull_stop: AtomicBool::new(false),
            connected_at: Mutex::new(Instant::now()),
            join: Mutex::new(Some(join)),
        }))
    }

    /// 当前底层 WebSocket 连接年龄（用于主动 Connection Rollover 判定）。
    pub fn age(&self) -> Duration {
        self.connected_at
            .lock()
            .map(|guard| guard.elapsed())
            .unwrap_or_default()
    }

    fn touch_connected_at(&self) {
        if let Ok(mut guard) = self.connected_at.lock() {
            *guard = Instant::now();
        }
    }

    /// 建立一条新的 WebSocket Upgrade 并无感接管 I/O 循环；逻辑会话与上下行通道保持不变。
    pub fn rollover(
        &self,
        endpoint_url: &str,
        token: &str,
        config: &WsConfig,
        affinity: &super::lb::LbAffinity,
    ) -> Result<(), String> {
        if self.is_closed() {
            return Err("WebSocket 隧道载体已关闭".to_string());
        }
        // 握手期间暂停向旧连接排空上行队列，确保新连接接管后再写下一帧。
        self.swapping.store(true, Ordering::SeqCst);
        let next = match connect_ws_stream(endpoint_url, token, config, affinity) {
            Ok(stream) => stream,
            Err(error) => {
                self.swapping.store(false, Ordering::SeqCst);
                self.touch_connected_at();
                return Err(error);
            }
        };
        let (ack_tx, ack_rx) = mpsc::channel::<()>();
        {
            let sender = match self.swap.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    self.swapping.store(false, Ordering::SeqCst);
                    return Err("WebSocket 轮换锁异常".to_string());
                }
            };
            if sender.send((next, ack_tx)).is_err() {
                self.swapping.store(false, Ordering::SeqCst);
                self.touch_connected_at();
                return Err("WebSocket I/O 线程已退出".to_string());
            }
        }
        self.touch_connected_at();
        match ack_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(()) => Ok(()),
            Err(_) => {
                self.swapping.store(false, Ordering::SeqCst);
                Err("WebSocket 连接轮换超时".to_string())
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn send_binary(&self, payload: &[u8]) -> Result<(), String> {
        if self.is_closed() {
            return Err("WebSocket 隧道载体已关闭".to_string());
        }
        let sender = self
            .outbound
            .lock()
            .map_err(|_| "WebSocket 发送锁异常".to_string())?;
        sender
            .send(payload.to_vec())
            .map_err(|_| "WebSocket 隧道载体已关闭".to_string())
    }

    /// 重置拉取停止标记（一次新的 `pull_stream` 开始前调用）。
    pub fn begin_pull(&self) {
        self.pull_stop.store(false, Ordering::SeqCst);
    }

    /// 在 `max_ms` 窗口内接收下行帧；超时或请求停止返回 `Ok(false)`，
    /// 回调返回 `false` 要求提前结束返回 `Ok(true)`（由调用方决定是否继续）。
    pub fn recv_frames<F: FnMut(Frame) -> bool>(
        &self,
        max_ms: u64,
        mut on_frame: F,
    ) -> Result<bool, String> {
        let deadline = Instant::now() + Duration::from_millis(max_ms.max(1));
        let receiver = self
            .inbound
            .lock()
            .map_err(|_| "WebSocket 接收锁异常".to_string())?;
        loop {
            if self.pull_stop.load(Ordering::SeqCst) {
                return Ok(false);
            }
            if self.is_closed() {
                return Err("WebSocket 隧道载体已关闭".to_string());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            let wait = remaining.min(Duration::from_millis(100));
            match receiver.recv_timeout(wait) {
                Ok(message) => {
                    let mut cursor = std::io::Cursor::new(message.as_slice());
                    loop {
                        match read_frame(&mut cursor) {
                            Ok(Some(frame)) => {
                                if !on_frame(frame) {
                                    return Ok(true);
                                }
                            }
                            Ok(None) => break,
                            Err(error) => {
                                return Err(format!("WebSocket 下行帧解析失败：{error}"));
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("WebSocket 隧道载体已关闭".to_string());
                }
            }
        }
    }

    /// 只唤醒当前 `recv_frames` 返回（不关闭连接，可在下一次复用）。
    pub fn request_stop_pull(&self) {
        self.pull_stop.store(true, Ordering::SeqCst);
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.pull_stop.store(true, Ordering::SeqCst);
        let handle = self.join.lock().ok().and_then(|mut guard| guard.take());
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for WsSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_config_parses_http_proxy_and_disables_for_other_schemes() {
        let settings = AppSettings {
            proxy: Some("http://user:pass@127.0.0.1:7890".into()),
            ..AppSettings::default()
        };
        let config = WsConfig::from_settings(&settings);
        assert!(config.allowed);
        let proxy = config.proxy.expect("应解析 http 代理");
        match proxy {
            ProxyConfig::Http(proxy) => {
                assert_eq!(proxy.host, "127.0.0.1");
                assert_eq!(proxy.port, 7890);
                let expected = base64::engine::general_purpose::STANDARD.encode(b"user:pass");
                assert_eq!(
                    proxy.authorization.as_deref(),
                    Some(format!("Basic {expected}").as_str())
                );
            }
            ProxyConfig::Socks5(_) => panic!("应为 HTTP 代理"),
        }

        let no_scheme = AppSettings {
            proxy: Some("127.0.0.1:8080".into()),
            ..AppSettings::default()
        };
        let config = WsConfig::from_settings(&no_scheme);
        assert!(config.allowed);
        assert!(
            matches!(&config.proxy, Some(ProxyConfig::Http(proxy)) if proxy.port == 8080),
            "无 scheme 代理应默认为 http 代理"
        );

        let socks = AppSettings {
            proxy: Some("socks5://user:pass@127.0.0.1:1080".into()),
            ..AppSettings::default()
        };
        let config = WsConfig::from_settings(&socks);
        assert!(config.allowed, "SOCKS5 代理应支持原始连接");
        match config.proxy.expect("应解析 SOCKS5 代理") {
            ProxyConfig::Socks5(proxy) => {
                assert_eq!(proxy.host, "127.0.0.1");
                assert_eq!(proxy.port, 1080);
                assert_eq!(proxy.username.as_deref(), Some("user"));
                assert_eq!(proxy.password.as_deref(), Some("pass"));
            }
            ProxyConfig::Http(_) => panic!("应为 SOCKS5 代理"),
        }

        let unsupported = AppSettings {
            proxy: Some("https://127.0.0.1:8443".into()),
            ..AppSettings::default()
        };
        let config = WsConfig::from_settings(&unsupported);
        assert!(!config.allowed, "https:// 代理本身应回退 HTTP 载体");
        assert!(config.proxy.is_none());
    }

    #[test]
    fn rfc6455_accept_vector_and_sha1() {
        assert_eq!(
            ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
    }

    #[test]
    fn extracts_fragmented_and_control_frames() {
        let mut buf = vec![0x02, 3, b'a', b'b', b'c']; // FIN=0 binary len=3
        let mut frag = Vec::new();
        let mut active = false;
        let empty = extract_ws_frames(&mut buf, &mut frag, &mut active).unwrap();
        assert!(empty.messages.is_empty() && active);
        // ping + continuation final
        buf.extend_from_slice(&[0x89, 2, b'h', b'i']);
        buf.extend_from_slice(&[0x80, 2, b'd', b'e']);
        let out = extract_ws_frames(&mut buf, &mut frag, &mut active).unwrap();
        assert_eq!(out.messages, vec![b"abcde".to_vec()]);
        assert_eq!(out.controls, vec![(0xA, b"hi".to_vec())]);
        assert!(buf.is_empty() && !active);
    }

    #[test]
    fn handshake_reports_instance_lost_on_route_drift() {
        use std::io::Write;
        use std::net::TcpListener;

        let affinity = super::super::lb::LbAffinity::new();
        let _ = affinity.capture_pairs_checked(&[("X-LB-Route", "pod-1")]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => request.push(byte[0]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&request);
            let key = text
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(name, value)| {
                        name.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| value.trim().to_string())
                    })
                })
                .unwrap_or_default();
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nX-LB-Route: pod-2\r\n\r\n",
                ws_accept(&key)
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        let config = WsConfig {
            tls_verify: true,
            tls_ca_file: None,
            timeout: Duration::from_secs(2),
            proxy: None,
            allowed: true,
        };
        let error = match WsSession::connect(
            &format!("http://127.0.0.1:{port}/shell.js"),
            "token",
            &config,
            &affinity,
        ) {
            Ok(_) => panic!("路由头漂移应返回 INSTANCE_LOST"),
            Err(error) => error,
        };
        assert!(error.starts_with("INSTANCE_LOST:"), "{error}");
        let lost = affinity.instance_lost().expect("应记录节点漂移");
        assert_eq!(lost.marker, "header:x-lb-route");
        assert_eq!(lost.previous, "pod-1");
        assert_eq!(lost.current, "pod-2");
        let _ = handle.join();
    }
}
