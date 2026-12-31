//! HTTP/1.1 分块双向流载体客户端（`HalfDuplexChunked`）。
//!
//! 与 WebSocket FullDuplex 类似，复用同一条 HTTP/1.1 连接：
//! - 上行以 `Transfer-Encoding: chunked` 持续写入 DoSword 帧；
//! - 下行读取服务端 `Transfer-Encoding: chunked` 响应体并解析为帧；
//! - 复用 `ws` 模块的 TCP/TLS 连接与 `LbAffinity` 亲和/失联检测逻辑。
//!
//! 当前仅 Node 独立服务（`node endpoint.js [port]`）提供 `?op=duplex` 服务端；
//! 不支持配置上游代理（与 WebSocket 直连一致，回退 HTTP 载体）。

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::frame::{Frame, read_frame};
use super::ws::{WsConfig, WsStream, build_tls_config, connect_target};

const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;
const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const IO_READ_TIMEOUT_MS: u64 = 20;

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|window| window == b"\r\n")
}

/// HTTP/1.1 `Transfer-Encoding: chunked` 响应解码器。
#[derive(Default)]
struct ChunkedDecoder {
    buf: Vec<u8>,
    remaining: Option<usize>,
    need_crlf: bool,
    finished: bool,
}

impl ChunkedDecoder {
    fn finished(&self) -> bool {
        self.finished
    }

    fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.finished {
                break;
            }
            if self.need_crlf {
                if self.buf.len() < 2 {
                    break;
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err("HTTP 分块流块尾缺少 CRLF".to_string());
                }
                self.buf.drain(..2);
                self.need_crlf = false;
                continue;
            }
            if let Some(remaining) = self.remaining {
                if self.buf.len() < remaining {
                    break;
                }
                out.push(self.buf[..remaining].to_vec());
                self.buf.drain(..remaining);
                self.remaining = None;
                self.need_crlf = true;
                continue;
            }
            let Some(pos) = find_crlf(&self.buf) else {
                if self.buf.len() > 128 {
                    return Err("HTTP 分块大小行过长".to_string());
                }
                break;
            };
            let line = String::from_utf8_lossy(&self.buf[..pos]).to_string();
            self.buf.drain(..pos + 2);
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| format!("HTTP 分块大小非法：{line}"))?;
            if size == 0 {
                self.finished = true;
                self.buf.clear();
                break;
            }
            if size > MAX_CHUNK_BYTES {
                return Err(format!("HTTP 分块过大：{size}"));
            }
            self.remaining = Some(size);
        }
        Ok(out)
    }
}

fn write_chunk(stream: &mut WsStream, payload: &[u8]) -> io::Result<()> {
    stream.write_all(format!("{:x}\r\n", payload.len()).as_bytes())?;
    stream.write_all(payload)?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

fn connect_http_stream(
    endpoint_url: &str,
    token: &str,
    config: &WsConfig,
    affinity: &super::lb::LbAffinity,
) -> Result<WsStream, String> {
    if !config.allowed {
        return Err(
            "配置了不受支持的上游代理（仅 http:// 与 socks5:// 代理支持 HTTP 分块流）".to_string(),
        );
    }
    let mut url = url::Url::parse(endpoint_url)
        .map_err(|error| format!("HTTP 分块流端点 URL 非法：{error}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    let secure = match scheme.as_str() {
        "http" | "ws" => false,
        "https" | "wss" => true,
        other => return Err(format!("HTTP 分块流不支持的 URL scheme：{other}")),
    };
    let host = url
        .host_str()
        .ok_or_else(|| "HTTP 分块流端点缺少主机名".to_string())?
        .to_string();
    let port = url.port().unwrap_or(if secure { 443 } else { 80 });
    url.set_query(None);
    url.set_fragment(None);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("op", "duplex");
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
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| format!("HTTP 分块流 TLS SNI 主机名非法：{host}"))?;
        let connection = rustls::ClientConnection::new(Arc::new(tls_config), server_name)
            .map_err(|error| format!("HTTP 分块流 TLS 初始化失败：{error}"))?;
        WsStream::Tls(Box::new(rustls::StreamOwned::new(connection, tcp)))
    } else {
        WsStream::Plain(tcp)
    };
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
        "POST {target} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nX-DSW-Tunnel-Token: {token}\r\n{extra_headers}\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("HTTP 分块流握手请求发送失败：{error}"))?;
    stream
        .flush()
        .map_err(|error| format!("HTTP 分块流握手请求发送失败：{error}"))?;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < MAX_HANDSHAKE_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => return Err("HTTP 分块流握手期间连接被关闭".to_string()),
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
                    return Err("HTTP 分块流握手超时".to_string());
                }
            }
            Err(error) => return Err(format!("HTTP 分块流握手读取失败：{error}")),
        }
    }
    if !response.ends_with(b"\r\n\r\n") {
        return Err("HTTP 分块流握手响应头过长或不完整".to_string());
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
    if !status.contains(" 200") {
        return Err(format!("HTTP 分块流被拒绝：{status}"));
    }
    let chunked = header_pairs.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    if !chunked {
        return Err("HTTP 分块流响应缺少 Transfer-Encoding: chunked".to_string());
    }
    Ok(stream)
}

fn io_loop(
    mut stream: WsStream,
    outbound: Receiver<Vec<u8>>,
    inbound: Sender<Vec<u8>>,
    stop: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(IO_READ_TIMEOUT_MS)));
    let mut decoder = ChunkedDecoder::default();
    let mut tmp = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        loop {
            match outbound.try_recv() {
                Ok(payload) => {
                    if payload.is_empty() {
                        continue;
                    }
                    if write_chunk(&mut stream, &payload).is_err() {
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let _ = stream.write_all(b"0\r\n\r\n");
                    let _ = stream.flush();
                    closed.store(true, Ordering::SeqCst);
                    return;
                }
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                closed.store(true, Ordering::SeqCst);
                return;
            }
            Ok(count) => {
                let pieces = match decoder.feed(&tmp[..count]) {
                    Ok(pieces) => pieces,
                    Err(_) => {
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
                };
                for piece in pieces {
                    if inbound.send(piece).is_err() {
                        closed.store(true, Ordering::SeqCst);
                        return;
                    }
                }
                if decoder.finished() {
                    closed.store(true, Ordering::SeqCst);
                    return;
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
    let _ = stream.write_all(b"0\r\n\r\n");
    let _ = stream.flush();
    closed.store(true, Ordering::SeqCst);
}

/// 已建立的 HTTP/1.1 分块双向流会话（线程安全，可跨线程发送/拉取）。
pub struct HttpDuplexSession {
    outbound: Mutex<Sender<Vec<u8>>>,
    inbound: Mutex<Receiver<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    pull_stop: AtomicBool,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl HttpDuplexSession {
    /// 对 `endpoint_url` 发起 `POST ?op=duplex`（`Transfer-Encoding: chunked`）并启动 I/O 线程。
    pub fn connect(
        endpoint_url: &str,
        token: &str,
        config: &WsConfig,
        affinity: &super::lb::LbAffinity,
    ) -> Result<Arc<Self>, String> {
        let stream = connect_http_stream(endpoint_url, token, config, affinity)?;
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let stop = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_closed = Arc::clone(&closed);
        let join =
            thread::spawn(move || io_loop(stream, out_rx, in_tx, thread_stop, thread_closed));
        Ok(Arc::new(Self {
            outbound: Mutex::new(out_tx),
            inbound: Mutex::new(in_rx),
            stop,
            closed,
            pull_stop: AtomicBool::new(false),
            join: Mutex::new(Some(join)),
        }))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn send_frames(&self, payload: &[u8]) -> Result<(), String> {
        if self.is_closed() {
            return Err("HTTP 分块流隧道载体已关闭".to_string());
        }
        if payload.is_empty() {
            return Ok(());
        }
        let sender = self
            .outbound
            .lock()
            .map_err(|_| "HTTP 分块流发送锁异常".to_string())?;
        sender
            .send(payload.to_vec())
            .map_err(|_| "HTTP 分块流隧道载体已关闭".to_string())
    }

    pub fn begin_pull(&self) {
        self.pull_stop.store(false, Ordering::SeqCst);
    }

    /// 在 `max_ms` 窗口内接收下行帧；超时或请求停止返回 `Ok(false)`，
    /// 回调返回 `false` 要求提前结束返回 `Ok(true)`。
    pub fn recv_frames<F: FnMut(Frame) -> bool>(
        &self,
        max_ms: u64,
        mut on_frame: F,
    ) -> Result<bool, String> {
        let deadline = Instant::now() + Duration::from_millis(max_ms.max(1));
        let receiver = self
            .inbound
            .lock()
            .map_err(|_| "HTTP 分块流接收锁异常".to_string())?;
        loop {
            if self.pull_stop.load(Ordering::SeqCst) {
                return Ok(false);
            }
            if self.is_closed() {
                return Err("HTTP 分块流隧道载体已关闭".to_string());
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
                                return Err(format!("HTTP 分块流下行帧解析失败：{error}"));
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("HTTP 分块流隧道载体已关闭".to_string());
                }
            }
        }
    }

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

impl Drop for HttpDuplexSession {
    fn drop(&mut self) {
        self.close();
    }
}
