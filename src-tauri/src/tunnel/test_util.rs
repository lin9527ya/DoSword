//! 隧道模块测试夹具：真实 PHP 内置服务器、本地 TCP 回显目标与最小文件协议。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use dosword_sdk::domain::AppSettings;
use dosword_sdk::{Protocol, ProtocolError, SessionState};

pub(crate) fn php_available() -> bool {
    Command::new("php")
        .arg("-v")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

pub(crate) fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定临时端口");
    listener.local_addr().unwrap().port()
}

pub(crate) struct PhpServer {
    child: Child,
    pub(crate) port: u16,
    dir: PathBuf,
}

impl PhpServer {
    pub(crate) fn start(dir: PathBuf) -> Self {
        let port = free_port();
        let mut command = Command::new("php");
        command
            .arg("-S")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-t")
            .arg(&dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !cfg!(windows) {
            command.env("PHP_CLI_SERVER_WORKERS", "4");
        }
        let child = command.spawn().expect("启动 PHP 内置服务器");
        let server = Self { child, port, dir };
        for _ in 0..80 {
            if TcpStream::connect(("127.0.0.1", server.port)).is_ok() {
                return server;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("PHP 内置服务器未在预期时间内就绪");
    }
}

impl Drop for PhpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 一次性 TCP 目标：读完全部输入后回 `prefix + input` 并关闭连接。
pub(crate) struct EchoTarget {
    pub(crate) port: u16,
    handle: Option<thread::JoinHandle<()>>,
}

impl EchoTarget {
    pub(crate) fn start(response_prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定目标端口");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut input = Vec::new();
                let _ = stream.read_to_end(&mut input);
                let mut reply = response_prefix.to_vec();
                reply.extend_from_slice(&input);
                let _ = stream.write_all(&reply);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        Self {
            port,
            handle: Some(handle),
        }
    }

    pub(crate) fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            let _ = handle.join();
        }
    }
}

/// 持续回显 TCP 目标：每个连接把读到的字节原样写回，支持多条并发连接。
pub(crate) struct StreamEcho {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl StreamEcho {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回显端口");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(count) => {
                                        if stream.write_all(&buf[..count]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, stop }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for StreamEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// UDP 回显目标：把收到的每个数据报原样发回来源。
pub(crate) struct UdpEcho {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl UdpEcho {
    pub(crate) fn start() -> Self {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("绑定 UDP 回显端口");
        let port = socket.local_addr().unwrap().port();
        socket.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !stop_thread.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buf) {
                    Ok((count, source)) => {
                        let _ = socket.send_to(&buf[..count], source);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, stop }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// 测试用最小协议：仅实现 write_file / delete_path 到本地目录。
pub(crate) struct FileOnlyProtocol;

impl Protocol for FileOnlyProtocol {
    fn id(&self) -> &'static str {
        "test.file_only"
    }
    fn display_name(&self) -> &'static str {
        "FileOnly"
    }
    fn requires_network(&self) -> bool {
        false
    }
    fn probe(
        &self,
        _profile: &dosword_sdk::domain::ShellProfile,
        _settings: &AppSettings,
    ) -> Result<dosword_sdk::domain::ProbeResult, ProtocolError> {
        Err(ProtocolError::NotSupported("probe".into()))
    }
    fn connect(
        &self,
        _profile: &dosword_sdk::domain::ShellProfile,
        _settings: &AppSettings,
    ) -> Result<(Box<dyn SessionState>, dosword_sdk::domain::ProbeResult), ProtocolError> {
        Err(ProtocolError::NotSupported("connect".into()))
    }
    fn execute_command(
        &self,
        _session: &dyn SessionState,
        _command: &str,
        _settings: &AppSettings,
    ) -> Result<dosword_sdk::domain::CommandOutput, ProtocolError> {
        Err(ProtocolError::NotSupported("exec".into()))
    }
    fn list_dir(
        &self,
        _session: &dyn SessionState,
        _path: &str,
        _settings: &AppSettings,
    ) -> Result<dosword_sdk::domain::DirListing, ProtocolError> {
        Err(ProtocolError::NotSupported("list".into()))
    }
    fn read_file(
        &self,
        _session: &dyn SessionState,
        _path: &str,
        _settings: &AppSettings,
    ) -> Result<Vec<u8>, ProtocolError> {
        Err(ProtocolError::NotSupported("read".into()))
    }
    fn write_file(
        &self,
        _session: &dyn SessionState,
        path: &str,
        content: &[u8],
        _settings: &AppSettings,
    ) -> Result<(), ProtocolError> {
        std::fs::write(path, content).map_err(|error| ProtocolError::ServerError(error.to_string()))
    }
    fn delete_path(
        &self,
        _session: &dyn SessionState,
        path: &str,
        _settings: &AppSettings,
    ) -> Result<(), ProtocolError> {
        std::fs::remove_file(path).map_err(|error| ProtocolError::ServerError(error.to_string()))
    }
    fn rename_path(
        &self,
        _session: &dyn SessionState,
        _from: &str,
        _to: &str,
        _settings: &AppSettings,
    ) -> Result<(), ProtocolError> {
        Err(ProtocolError::NotSupported("rename".into()))
    }
}

pub(crate) struct DummySession;
impl SessionState for DummySession {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
