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
use std::sync::atomic::{AtomicBool, Ordering};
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
        }
    }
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

struct ConnectionContext {
    inner: Arc<Mutex<PumpInner>>,
    stop: Arc<AtomicBool>,
    guard: TargetGuard,
    credentials: Option<(String, String)>,
    /// 常驻 PHP daemon 可用时才开启 UDP ASSOCIATE（UDP 伪流由 daemon 实现）。
    udp_enabled: bool,
    /// 目标侧 PHP 端点客户端（用于域名解析后 IP 策略复检）。
    client: PhpCarrierClient,
}

/// 本地 SOCKS5 监听器（每条隧道一个）。`Drop` 时停止监听并通知载体退出。
pub struct Socks5TunnelServer {
    tunnel_id: String,
    local_addr: String,
    port: u16,
    stop: Arc<AtomicBool>,
    client: PhpCarrierClient,
}

impl Socks5TunnelServer {
    pub fn start(
        tunnel_id: String,
        client: PhpCarrierClient,
        options: Socks5Options,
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
        // 优先确保常驻 PHP 端点在线（跨 pull 窗口保持目标 socket）；失败则回落旧版。
        let _ = client.ensure_persistent();
        let udp_enabled = client.is_persistent();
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

        let pull_client = client.clone();
        let pull_inner = Arc::clone(&inner);
        let pull_stop = Arc::clone(&stop);
        thread::spawn(move || pull_loop(pull_client, pull_inner, pull_stop, wire_id, window_ms));

        let ctx = Arc::new(ConnectionContext {
            inner,
            stop: Arc::clone(&stop),
            guard,
            credentials,
            udp_enabled,
            client: client.clone(),
        });
        let accept_stop = Arc::clone(&stop);
        thread::spawn(move || accept_loop(listener, ctx, accept_stop));

        Ok(Self {
            tunnel_id,
            local_addr,
            port,
            stop,
            client,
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
    UdpAssociate,
}

struct SocksRequest {
    kind: SocksCommandKind,
    host: String,
    port: u16,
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

/// SOCKS5 服务端握手（RFC 1928 + 可选 RFC 1929 用户名密码认证）。
fn server_socks5_handshake(
    stream: &mut TcpStream,
    credentials: Option<&(String, String)>,
) -> Result<SocksRequest, String> {
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|error| format!("读取 SOCKS5 握手失败：{error}"))?;
    if greeting[0] != 0x05 {
        return Err("非 SOCKS5 客户端".to_string());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream
        .read_exact(&mut methods)
        .map_err(|error| error.to_string())?;
    if let Some((username, password)) = credentials {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]);
            return Err("客户端未提供用户名密码认证方式".to_string());
        }
        stream
            .write_all(&[0x05, 0x02])
            .map_err(|error| error.to_string())?;
        // RFC 1929 子协商：VER(1) ULEN UNAME PLEN PASSWD
        let mut auth_head = [0u8; 2];
        stream
            .read_exact(&mut auth_head)
            .map_err(|error| error.to_string())?;
        if auth_head[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err("用户名密码认证版本错误".to_string());
        }
        let mut uname = vec![0u8; auth_head[1] as usize];
        stream
            .read_exact(&mut uname)
            .map_err(|error| error.to_string())?;
        let mut plen = [0u8; 1];
        stream
            .read_exact(&mut plen)
            .map_err(|error| error.to_string())?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream
            .read_exact(&mut passwd)
            .map_err(|error| error.to_string())?;
        let ok = constant_time_eq(&uname, username.as_bytes())
            && constant_time_eq(&passwd, password.as_bytes());
        if !ok {
            let _ = stream.write_all(&[0x01, 0x01]);
            return Err("用户名或密码错误".to_string());
        }
        stream
            .write_all(&[0x01, 0x00])
            .map_err(|error| error.to_string())?;
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xff]);
            return Err("客户端不支持免认证".to_string());
        }
        stream
            .write_all(&[0x05, 0x00])
            .map_err(|error| error.to_string())?;
    }

    let mut request = [0u8; 4];
    stream
        .read_exact(&mut request)
        .map_err(|error| format!("读取 SOCKS5 请求失败：{error}"))?;
    if request[0] != 0x05 || request[2] != 0x00 {
        return Err("SOCKS5 请求格式错误".to_string());
    }
    let kind = match request[1] {
        0x01 => SocksCommandKind::Connect,
        0x03 => SocksCommandKind::UdpAssociate,
        other => {
            let _ = send_socks_reply(stream, 0x07);
            return Err(format!("不支持的 SOCKS5 命令：0x{other:02x}"));
        }
    };
    let (host, port) = read_addr_tail(stream, request[3])?;
    Ok(SocksRequest { kind, host, port })
}

enum TargetReject {
    Policy,
    ResolveFailed,
}

/// 对目标侧解析返回的 IP 列表逐个做策略复检（元数据/链路本地 + CIDR 白/黑名单）。
/// 要求**所有**解析结果都通过，任一被拒绝即拒绝该域名，避免多 A 记录集合绕过；
/// 通过后返回首个 IP 作为固定连接地址（消除 DNS rebinding / 二次解析差异）。
fn check_resolved_ips(guard: &TargetGuard, host: &str, ips: &[IpAddr]) -> Result<String, String> {
    if ips.is_empty() {
        return Err(format!("域名 {host} 未解析到任何 IP"));
    }
    let mut chosen: Option<String> = None;
    for ip in ips {
        let text = ip.to_string();
        guard
            .check(&text)
            .map_err(|reason| format!("域名 {host} 解析得到的 {text} 未通过策略复检：{reason}"))?;
        if chosen.is_none() {
            chosen = Some(text);
        }
    }
    Ok(chosen.expect("ips 非空"))
}

/// 将 SOCKS5 请求目标解析为可固定连接的 IP：
/// - IP 字面量直接走 `TargetGuard`；
/// - 域名先由目标侧 PHP 端点解析，再对全部解析 IP 做策略复检，返回首个通过策略的 IP。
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
    let ips = ctx
        .client
        .resolve_host(host)
        .map_err(|_| TargetReject::ResolveFailed)?;
    check_resolved_ips(&ctx.guard, host, &ips).map_err(|_| TargetReject::Policy)
}

fn handle_client(mut client: TcpStream, ctx: Arc<ConnectionContext>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match server_socks5_handshake(&mut client, ctx.credentials.as_ref()) {
        Ok(request) => request,
        Err(_) => return,
    };
    match request.kind {
        SocksCommandKind::Connect => {
            handle_connect(client, ctx, request.host, request.port);
        }
        SocksCommandKind::UdpAssociate => {
            handle_udp_associate(client, ctx);
        }
    }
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
    if send_socks_reply(&mut client, 0x00).is_err() {
        cleanup_stream(&ctx.inner, stream_id, generation);
        return;
    }
    let _ = client.set_read_timeout(Some(LOCAL_READ_POLL));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let mut pending: Vec<u8> = Vec::new();
    let mut pending_offset = 0usize;
    let mut local_fin = false;
    let mut local_fin_sent = false;
    let mut remote_fin = false;

    'bridge: loop {
        if ctx.stop.load(Ordering::Relaxed) {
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
    if !ctx.udp_enabled {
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

    loop {
        if ctx.stop.load(Ordering::Relaxed) {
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
                    let connect_host = match resolve_pinned_target(&ctx, &host) {
                        Ok(ip) => ip,
                        Err(_) => continue,
                    };
                    let target = target_address(&host, port);
                    if !streams.contains_key(&target) {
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
    }
    for (_, state) in streams.drain() {
        cleanup_stream(&ctx.inner, state.stream_id, state.generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::test_util::*;
    use crate::tunnel::webshell::deploy_php_carrier;
    use dosword_sdk::domain::AppSettings;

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
            check_resolved_ips(&guard, "ok.example", &[IpAddr::V4(ip)]).unwrap(),
            "10.2.3.4"
        );
        assert!(check_resolved_ips(&guard, "mixed.example", &mixed).is_err());
        assert!(check_resolved_ips(&guard, "deny.example", &denied).is_err());
        assert!(check_resolved_ips(&TargetGuard::default(), "meta.example", &metadata).is_err());
        assert!(check_resolved_ips(&guard, "empty.example", &[]).is_err());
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
}
