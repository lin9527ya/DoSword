//! 隧道模块测试夹具：真实 PHP 内置服务器、本地 TCP 回显目标与最小文件协议。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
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
        Self::start_with_tmpdir(dir, None)
    }

    /// 以独立 TMPDIR 启动 PHP 服务器（模拟不同 Pod 的本地临时状态）。
    pub(crate) fn start_with_tmpdir(dir: PathBuf, tmpdir: Option<PathBuf>) -> Self {
        Self::start_with_env(dir, tmpdir, &[])
    }

    /// 同时注入自定义环境变量（如 Mesh Relay 的 DSW_MESH_NODE / DSW_MESH_CONFIG）。
    pub(crate) fn start_with_env(
        dir: PathBuf,
        tmpdir: Option<PathBuf>,
        envs: &[(&str, &str)],
    ) -> Self {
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
        if let Some(tmpdir) = tmpdir {
            command.env("TMPDIR", tmpdir);
        }
        for (name, value) in envs {
            command.env(name, value);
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

/// Python 内置 CGI 服务器（`http.server --cgi`）：用于验证 Python / Node CGI 隧道端点。
pub(crate) struct CgiServer {
    child: Child,
    pub(crate) port: u16,
    dir: PathBuf,
}

impl CgiServer {
    pub(crate) fn start(dir: PathBuf) -> Self {
        Self::start_with_env(dir, &[])
    }

    pub(crate) fn start_with_env(dir: PathBuf, envs: &[(&str, &str)]) -> Self {
        let port = free_port();
        let script = r#"
import http.server, os, subprocess, sys, urllib.parse
ROOT = os.path.realpath(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    wbufsize = 0
    def log_message(self, *a): pass
    def do_GET(self): self.handle_req()
    def do_POST(self): self.handle_req()
    def handle_req(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        full = os.path.realpath(os.path.join(ROOT, path.lstrip('/')))
        if (not full.startswith(ROOT + os.sep) or not os.path.isfile(full)
                or not os.access(full, os.X_OK)):
            body = b'not found'
            self.send_response(404)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        length = int(self.headers.get('Content-Length') or 0)
        data = self.rfile.read(length) if length > 0 else b''
        env = dict(os.environ)
        env.update({
            'GATEWAY_INTERFACE': 'CGI/1.1',
            'REQUEST_METHOD': self.command,
            'QUERY_STRING': parsed.query,
            'SCRIPT_NAME': path,
            'PATH_INFO': path,
            'PATH_TRANSLATED': full,
            'SERVER_NAME': self.server.server_address[0],
            'SERVER_PORT': str(self.server.server_address[1]),
            'SERVER_PROTOCOL': 'HTTP/1.0',
            'REMOTE_ADDR': self.client_address[0],
            'CONTENT_LENGTH': str(len(data)),
            'CONTENT_TYPE': self.headers.get('Content-Type', ''),
        })
        for key, value in self.headers.items():
            name = 'HTTP_' + key.upper().replace('-', '_')
            if name not in ('HTTP_CONTENT_LENGTH', 'HTTP_CONTENT_TYPE'):
                env[name] = value
        proc = subprocess.Popen([full], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=env)
        try:
            if data:
                proc.stdin.write(data)
            proc.stdin.close()
        except Exception:
            pass
        status = 200
        out_headers = []
        while True:
            line = proc.stdout.readline()
            if not line or line in (b'\r\n', b'\n'):
                break
            text = line.decode('latin-1').strip('\r\n')
            if ':' not in text:
                continue
            key, value = text.split(':', 1)
            if key.lower() == 'status':
                try:
                    status = int(value.strip().split()[0])
                except Exception:
                    pass
            else:
                out_headers.append((key.strip(), value.strip()))
        self.send_response(status)
        for key, value in out_headers:
            if key.lower() not in ('content-length', 'transfer-encoding', 'connection'):
                self.send_header(key, value)
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            while True:
                chunk = proc.stdout.read1(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            proc.stdout.close()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
srv.daemon_threads = True
srv.serve_forever()
"#;
        let mut command = Command::new("python3");
        command
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(&dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in envs {
            command.env(name, value);
        }
        let child = command.spawn().expect("启动 Python CGI 测试服务器");
        let server = Self { child, port, dir };
        if !crate::protocol::wait_http_ready(port, 10_000) {
            panic!("Python CGI 测试服务器未在预期时间内就绪");
        }
        server
    }
}

impl Drop for CgiServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 强制缓冲响应体的 HTTP 反代测试夹具：等待上游响应完整结束后再一次性返回，
/// 用于验证 `probe_stream` 检测缓冲与 `ShortPoll` 降级路径。
pub(crate) struct BufferingProxy {
    child: Child,
    pub(crate) port: u16,
}

impl BufferingProxy {
    pub(crate) fn start(upstream_port: u16) -> Self {
        let port = free_port();
        let script = r#"
import http.server, http.client, sys
UP = int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    wbufsize = 0
    def log_message(self, *a): pass
    def do_GET(self): self.proxy()
    def do_POST(self): self.proxy()
    def proxy(self):
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in ('host', 'connection', 'accept-encoding', 'content-length'):
                continue
            headers[key] = value
        if body is not None:
            headers['Content-Length'] = str(len(body))
        try:
            conn = http.client.HTTPConnection('127.0.0.1', UP, timeout=15)
            conn.request(self.command, self.path,
                         body=body if body is not None else None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
            out_headers = resp.getheaders()
            conn.close()
        except Exception as exc:
            data = ('proxy error: ' + str(exc)).encode()
            status = 502
            out_headers = [('Content-Type', 'text/plain')]
        self.send_response(status)
        for key, value in out_headers:
            if key.lower() in ('transfer-encoding', 'connection', 'content-length'):
                continue
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
srv.daemon_threads = True
srv.serve_forever()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(upstream_port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动缓冲反代测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_http_ready(port, 10_000) {
            panic!("缓冲反代测试夹具未在预期时间内就绪");
        }
        proxy
    }
}

impl Drop for BufferingProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 模拟 LB 粘性亲和的流式反代：
/// 首个请求允许无 Cookie 并返回 `Set-Cookie: SERVERID=node-A` + `X-LB-Route: pod-1`；
/// 之后缺少该 Cookie 或路由头的请求一律返回 503（模拟漂移到其它副本被拒）。
/// `/__stats` 返回转发/命中计数，供测试核对客户端确实回带了亲和标记。
pub(crate) struct StickyProxy {
    child: Child,
    pub(crate) port: u16,
}

impl StickyProxy {
    pub(crate) fn start(upstream_port: u16) -> Self {
        let port = free_port();
        let script = r#"
import http.server, http.client, sys, threading, json
UP = int(sys.argv[2])
LOCK = threading.Lock()
STATE = {"issued": False, "forwarded": 0, "with_cookie": 0, "with_route": 0, "missing": 0}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    wbufsize = 0
    def log_message(self, *a): pass
    def do_GET(self): self.proxy()
    def do_POST(self): self.proxy()
    def proxy(self):
        if self.path == '/__stats':
            with LOCK:
                data = json.dumps(STATE).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        cookie = self.headers.get('Cookie') or ''
        route = self.headers.get('X-LB-Route') or ''
        has_cookie = 'SERVERID=node-A' in cookie
        has_route = route == 'pod-1'
        with LOCK:
            if not STATE['issued']:
                STATE['issued'] = True
                allowed = True
            else:
                allowed = has_cookie and has_route
            if allowed:
                STATE['forwarded'] += 1
                if has_cookie:
                    STATE['with_cookie'] += 1
                if has_route:
                    STATE['with_route'] += 1
            else:
                STATE['missing'] += 1
        if not allowed:
            body = b'AFFINITY_MISSING'
            self.send_response(503)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in ('host', 'connection', 'accept-encoding', 'content-length'):
                continue
            headers[key] = value
        if body is not None:
            headers['Content-Length'] = str(len(body))
        try:
            conn = http.client.HTTPConnection('127.0.0.1', UP, timeout=20)
            conn.request(self.command, self.path,
                         body=body if body is not None else None, headers=headers)
            resp = conn.getresponse()
        except Exception as exc:
            data = ('proxy error: ' + str(exc)).encode()
            self.send_response(502)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() in ('transfer-encoding', 'connection', 'content-length', 'set-cookie'):
                continue
            self.send_header(key, value)
        self.send_header('Set-Cookie', 'SERVERID=node-A; Path=/')
        self.send_header('X-LB-Route', 'pod-1')
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            conn.close()
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
srv.daemon_threads = True
srv.serve_forever()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(upstream_port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动粘性 LB 反代测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_tcp_ready(port, 10_000) {
            panic!("粘性 LB 反代测试夹具未在预期时间内就绪");
        }
        proxy
    }
}

impl Drop for StickyProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 模拟 LB 节点漂移的反代：初始返回 node-A / pod-1，调用 `/__switch` 后所有响应改为
/// node-B / pod-2（上游仍为同一 PHP 端点，用于验证客户端按亲和标记快速判定 INSTANCE_LOST）。
pub(crate) struct DriftProxy {
    child: Child,
    pub(crate) port: u16,
}

impl DriftProxy {
    pub(crate) fn start(upstream_port: u16) -> Self {
        Self::start_with_failover(upstream_port, upstream_port)
    }

    /// 初始转发到 `upstream_a`（node-A/pod-1）；`/__switch` 后切换到 `upstream_b`
    /// 并返回 node-B/pod-2 标记（模拟新 Pod 实例与 LB 漂移）。
    pub(crate) fn start_with_failover(upstream_a: u16, upstream_b: u16) -> Self {
        let port = free_port();
        let script = r#"
import http.server, http.client, sys, threading, json
UP = int(sys.argv[2])
ALT = int(sys.argv[3]) if len(sys.argv) > 3 else UP
LOCK = threading.Lock()
STATE = {"node": "A", "up": UP, "forwarded": 0}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    wbufsize = 0
    def log_message(self, *a): pass
    def do_GET(self): self.proxy()
    def do_POST(self): self.proxy()
    def proxy(self):
        if self.path == '/__switch':
            with LOCK:
                STATE['node'] = 'B'
                STATE['up'] = ALT
            data = b'{"node":"node-B"}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in ('host', 'connection', 'accept-encoding', 'content-length'):
                continue
            headers[key] = value
        if body is not None:
            headers['Content-Length'] = str(len(body))
        with LOCK:
            node = STATE['node']
            up = STATE['up']
            STATE['forwarded'] += 1
        try:
            conn = http.client.HTTPConnection('127.0.0.1', up, timeout=20)
            conn.request(self.command, self.path,
                         body=body if body is not None else None, headers=headers)
            resp = conn.getresponse()
        except Exception as exc:
            data = ('proxy error: ' + str(exc)).encode()
            self.send_response(502)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() in ('transfer-encoding', 'connection', 'content-length', 'set-cookie', 'x-lb-route'):
                continue
            self.send_header(key, value)
        if node == 'A':
            self.send_header('Set-Cookie', 'SERVERID=node-A; Path=/')
            self.send_header('X-LB-Route', 'pod-1')
        else:
            self.send_header('Set-Cookie', 'SERVERID=node-B; Path=/')
            self.send_header('X-LB-Route', 'pod-2')
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            conn.close()
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
srv.daemon_threads = True
srv.serve_forever()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(upstream_a.to_string())
            .arg(upstream_b.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动节点漂移反代测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_tcp_ready(port, 10_000) {
            panic!("节点漂移反代测试夹具未在预期时间内就绪");
        }
        proxy
    }

    pub(crate) fn switch_to_b(&self) {
        let body = reqwest::blocking::Client::new()
            .get(format!("http://127.0.0.1:{}/__switch", self.port))
            .timeout(Duration::from_secs(3))
            .send()
            .expect("切换漂移反代节点")
            .text()
            .expect("读取切换结果");
        assert!(body.contains("node-B"), "漂移反代切换失败：{body}");
    }
}

impl Drop for DriftProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 无粘性轮询反代：每个请求依次转发到 upstream A/B，不加任何 LB 亲和标记，
/// 用于验证跨 Pod Mesh Relay（非 owner 节点转发请求到 owner 内部端点）。
pub(crate) struct RoundRobinProxy {
    child: Child,
    pub(crate) port: u16,
}

impl RoundRobinProxy {
    pub(crate) fn start(upstream_a: u16, upstream_b: u16) -> Self {
        let port = free_port();
        let script = r#"
import http.server, http.client, sys, threading, json
UPS = [int(sys.argv[2]), int(sys.argv[3])]
LOCK = threading.Lock()
STATE = {"next": 0, "hits": [0, 0], "forced": None}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = 0
    def log_message(self, *a): pass
    def do_GET(self): self.proxy()
    def do_POST(self): self.proxy()
    def control(self):
        if self.path.startswith('/__force'):
            idx = 1 if 'to=b' in self.path else 0
            with LOCK:
                STATE['forced'] = idx
            data = b'{"ok":true}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return True
        if self.path == '/__stats':
            with LOCK:
                data = json.dumps(STATE).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return True
        return False
    def proxy(self):
        if self.control():
            return
        with LOCK:
            if STATE['forced'] is not None:
                idx = STATE['forced']
                STATE['forced'] = None
            else:
                idx = STATE['next']
                STATE['next'] = 1 - idx
            STATE['hits'][idx] += 1
        up = UPS[idx]
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in ('host', 'accept-encoding', 'content-length'):
                continue
            headers[key] = value
        headers['Connection'] = 'close'
        if body is not None:
            headers['Content-Length'] = str(len(body))
        try:
            conn = http.client.HTTPConnection('127.0.0.1', up, timeout=20)
            conn.request(self.command, self.path,
                         body=body if body is not None else None, headers=headers)
            resp = conn.getresponse()
        except Exception as exc:
            data = ('proxy error: ' + str(exc)).encode()
            self.send_response(502)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() in ('transfer-encoding', 'connection', 'content-length'):
                continue
            self.send_header(key, value)
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            conn.close()
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H)
srv.daemon_threads = True
srv.serve_forever()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(upstream_a.to_string())
            .arg(upstream_b.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动轮询反代测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_tcp_ready(port, 10_000) {
            panic!("轮询反代测试夹具未在预期时间内就绪");
        }
        proxy
    }

    pub(crate) fn force_next_to_b(&self) {
        let body = reqwest::blocking::Client::new()
            .get(format!("http://127.0.0.1:{}/__force?to=b", self.port))
            .timeout(Duration::from_secs(3))
            .send()
            .expect("强制轮询反代下一请求")
            .text()
            .expect("读取强制结果");
        assert!(body.contains("true"), "强制轮询反代失败：{body}");
    }

    pub(crate) fn stats(&self) -> String {
        reqwest::blocking::Client::new()
            .get(format!("http://127.0.0.1:{}/__stats", self.port))
            .timeout(Duration::from_secs(3))
            .send()
            .expect("读取轮询反代统计")
            .text()
            .expect("统计文本")
    }
}

impl Drop for RoundRobinProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 最小上游 HTTP 代理夹具：支持普通 HTTP 正向代理（reqwest 探测）与 `CONNECT`
/// 隧道（WebSocket / HTTP 分块双向流），可选 Basic 鉴权。
pub(crate) struct ConnectProxy {
    child: Child,
    pub(crate) port: u16,
}

impl ConnectProxy {
    pub(crate) fn start(require_auth: Option<(&str, &str)>) -> Self {
        let port = free_port();
        let expected = require_auth
            .map(|(user, pass)| {
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
            })
            .unwrap_or_default();
        let script = r#"
import socket, threading, sys, select, urllib.parse
port = int(sys.argv[1])
expected = sys.argv[2] if len(sys.argv) > 2 else ""
def read_head(c):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = c.recv(4096)
        if not chunk:
            return None, b""
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest
def auth_ok(lines):
    if not expected:
        return True
    for line in lines[1:]:
        if line.lower().startswith("proxy-authorization:"):
            val = line.split(":", 1)[1].strip()
            if val.lower() == "basic " + expected.lower():
                return True
    return False
def reject(c, code, reason, extra=""):
    body = ("HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\n\r\n" % (code, reason, extra)).encode("latin1")
    try:
        c.sendall(body)
    except OSError:
        pass
def relay(c, up):
    while True:
        r, _, _ = select.select([c, up], [], [], 120)
        if not r:
            return
        for x in r:
            y = up if x is c else c
            try:
                d = x.recv(65536)
            except OSError:
                d = b""
            if not d:
                return
            try:
                y.sendall(d)
            except OSError:
                return
def handle(c):
    up = None
    try:
        head, rest = read_head(c)
        if head is None:
            return
        lines = head.decode("latin1").split("\r\n")
        parts = lines[0].split()
        if len(parts) < 2:
            return
        method = parts[0].upper()
        if not auth_ok(lines):
            reject(c, 407, "Proxy Authentication Required", 'Proxy-Authenticate: Basic realm="dsw"\r\n')
            return
        if method == "CONNECT":
            host, port_text = parts[1].rsplit(":", 1)
            host = host.strip("[]")
            up = socket.create_connection((host, int(port_text)), timeout=10)
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                up.sendall(rest)
            relay(c, up)
            return
        u = urllib.parse.urlsplit(parts[1])
        if u.scheme != "http" or not u.hostname:
            reject(c, 400, "Bad Request")
            return
        host = u.hostname
        port_num = u.port or 80
        target = (u.path or "/") + (("?" + u.query) if u.query else "")
        up = socket.create_connection((host, port_num), timeout=10)
        out = ["%s %s HTTP/1.1" % (method, target)]
        skip = ("proxy-authorization", "proxy-connection", "connection", "keep-alive")
        has_host = False
        for line in lines[1:]:
            if not line:
                continue
            name = line.split(":", 1)[0].strip().lower()
            if name in skip:
                continue
            if name == "host":
                has_host = True
            out.append(line)
        if not has_host:
            out.append("Host: %s:%d" % (host, port_num))
        out.append("Connection: close")
        up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin1") + rest)
        relay(c, up)
    except Exception:
        pass
    finally:
        for sock in (c, up):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(&expected)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动 CONNECT 代理测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_tcp_ready(port, 10_000) {
            panic!("CONNECT 代理测试夹具未在预期时间内就绪");
        }
        proxy
    }
}

impl Drop for ConnectProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 最小上游 SOCKS5 代理夹具（CONNECT 命令，可选用户名密码认证）。
pub(crate) struct Socks5Proxy {
    child: Child,
    pub(crate) port: u16,
}

impl Socks5Proxy {
    pub(crate) fn start(require_auth: Option<(&str, &str)>) -> Self {
        let port = free_port();
        let expected = require_auth
            .map(|(user, pass)| format!("{user}:{pass}"))
            .unwrap_or_default();
        let script = r#"
import socket, threading, sys, select, struct
port = int(sys.argv[1])
expected = sys.argv[2] if len(sys.argv) > 2 else ""
def recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        chunk = c.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf
def relay(c, up):
    while True:
        r, _, _ = select.select([c, up], [], [], 120)
        if not r:
            return
        for x in r:
            y = up if x is c else c
            try:
                d = x.recv(65536)
            except OSError:
                d = b""
            if not d:
                return
            try:
                y.sendall(d)
            except OSError:
                return
def handle(c):
    up = None
    try:
        head = recv_exact(c, 2)
        if head is None or head[0] != 5:
            return
        methods = recv_exact(c, head[1])
        if methods is None:
            return
        want_auth = bool(expected)
        if want_auth and 2 in methods:
            c.sendall(b"\x05\x02")
            ver = recv_exact(c, 1)
            if ver is None or ver[0] != 1:
                return
            ulen = recv_exact(c, 1)
            if ulen is None:
                return
            user = recv_exact(c, ulen[0])
            plen = recv_exact(c, 1)
            if user is None or plen is None:
                return
            passwd = recv_exact(c, plen[0])
            if passwd is None:
                return
            if (user + b":" + passwd).decode("latin1") != expected:
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
        elif not want_auth and 0 in methods:
            c.sendall(b"\x05\x00")
        else:
            c.sendall(b"\x05\xff")
            return
        req = recv_exact(c, 4)
        if req is None or req[0] != 5:
            return
        if req[1] != 1:
            c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req[3]
        if atyp == 1:
            addr = recv_exact(c, 4)
            host = socket.inet_ntoa(addr) if addr else ""
        elif atyp == 3:
            alen = recv_exact(c, 1)
            if alen is None:
                return
            addr = recv_exact(c, alen[0])
            host = addr.decode("utf-8", "replace") if addr else ""
        elif atyp == 4:
            addr = recv_exact(c, 16)
            host = socket.inet_ntop(socket.AF_INET6, addr) if addr else ""
        else:
            c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        pbytes = recv_exact(c, 2)
        if pbytes is None:
            return
        port_num = struct.unpack(">H", pbytes)[0]
        try:
            up = socket.create_connection((host, port_num), timeout=10)
        except Exception:
            c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        relay(c, up)
    except Exception:
        pass
    finally:
        for sock in (c, up):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;
        let child = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(port.to_string())
            .arg(&expected)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动 SOCKS5 代理测试夹具");
        let proxy = Self { child, port };
        if !crate::protocol::wait_tcp_ready(port, 10_000) {
            panic!("SOCKS5 代理测试夹具未在预期时间内就绪");
        }
        proxy
    }
}

impl Drop for Socks5Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
        std::fs::write(path, content)
            .map_err(|error| ProtocolError::ServerError(error.to_string()))?;
        // 测试 CGI 端点（Python / Node）需要可执行位。
        #[cfg(unix)]
        if path.ends_with(".py") || path.ends_with(".js") {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
        }
        Ok(())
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
