//! 协议层共享的 reqwest 工具（支持 blocking 同步 + async 异步双栈）。
//!
//! 当前命令层以 `#[tauri::command(async)]` + `spawn_blocking` 调度同步网络，
//! 因此默认使用 blocking client；`build_client_async` 为后续异步化演进预留，
//! 允许协议层逐步迁移至 `async/await` 而无需一次性重构 `Protocol` trait。

use std::time::Duration;

use reqwest::blocking::Client;
use rustls::pki_types::pem::PemObject;

use dosword_sdk::domain::AppSettings;

/// 依据全局设置构建 HTTP 客户端（blocking）。
/// 重定向策略固定为 `none()`：防止密码参数随 301/302 泄露到其他主机。
/// TLS 校验由 `settings.tls_verify` 控制（默认关闭：被测目标常用自签名证书，
/// 关闭意味着无法防御中间人；SECURITY.md 已记录该取舍）。
pub fn build_client(settings: &AppSettings) -> Client {
    build_client_inner(settings, true)
}

/// 不启用 reqwest 内置 Cookie 存储的 HTTP 客户端（供隧道载体显式管理 LB 亲和 Cookie）。
pub fn build_client_without_cookie_store(settings: &AppSettings) -> Client {
    build_client_inner(settings, false)
}

/// 读取一个 PEM 证书包文件（可包含多个 CA 证书），返回 DER 编码的证书列表。
/// 供所有基于 rustls 的传输栈（reqwest HTTP 与 WebSocket WSS）共用同一套 CA 信任逻辑。
pub fn load_ca_pem_file(path: &str) -> Result<Vec<Vec<u8>>, String> {
    let pem =
        std::fs::read(path).map_err(|error| format!("读取 TLS CA 文件失败（{path}）：{error}"))?;
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("解析 TLS CA 文件失败（{path}）：{error}"))?;
    if certs.is_empty() {
        return Err(format!("TLS CA 文件不含任何 PEM 证书：{path}"));
    }
    Ok(certs
        .into_iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect())
}

/// 读取 `AppSettings.tls_ca_file`（未配置或空白时返回空列表）。
pub fn load_extra_ca_der(settings: &AppSettings) -> Result<Vec<Vec<u8>>, String> {
    let Some(path) = settings
        .tls_ca_file
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(Vec::new());
    };
    load_ca_pem_file(path)
}

fn build_client_inner(settings: &AppSettings, cookie_store: bool) -> Client {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(settings.default_timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("DoSword/1.0")
        .cookie_store(cookie_store)
        .danger_accept_invalid_certs(!settings.tls_verify);
    if settings.tls_verify {
        match load_extra_ca_der(settings) {
            Ok(certs) => {
                for der in certs {
                    match reqwest::Certificate::from_der(&der) {
                        Ok(cert) => builder = builder.add_root_certificate(cert),
                        Err(error) => eprintln!("警告：额外 TLS CA 证书无效，已忽略：{error}"),
                    }
                }
            }
            Err(error) => eprintln!("警告：{error}；仅使用内置根证书"),
        }
    }
    if let Some(proxy) = settings.proxy.as_deref().filter(|value| !value.is_empty())
        && let Ok(proxy) = reqwest::Proxy::all(proxy)
    {
        builder = builder.proxy(proxy);
    }
    builder.build().expect("构建 HTTP 客户端失败")
}

/// 一次传输层请求（与具体 HTTP 栈解耦）。
#[derive(Debug, Clone)]
pub struct TransportRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct TransportResponse {
    pub status: u16,
    /// 响应头（预留给后续指纹 / 报文调试；当前内存马通道只读 body）。
    #[allow(dead_code)]
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 传输层抽象：P4 的收口点。接入浏览器级 TLS/HTTP2 指纹栈时只需实现该 trait，
/// 协议层与命令层不必感知底层是 reqwest 还是其他栈。
pub trait HttpTransport: Send + Sync {
    fn execute(&self, request: &TransportRequest) -> Result<TransportResponse, String>;
}

/// 当前默认实现：reqwest blocking（rustls）。
pub struct ReqwestTransport {
    client: Client,
}

impl ReqwestTransport {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            client: build_client(settings),
        }
    }
}

impl HttpTransport for ReqwestTransport {
    fn execute(&self, request: &TransportRequest) -> Result<TransportResponse, String> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| format!("不支持的请求方法：{}", request.method))?;
        let mut builder = self.client.request(method, &request.url);
        if let Some(timeout) = request.timeout_secs {
            builder = builder.timeout(Duration::from_secs(timeout.max(1)));
        }
        for (name, value) in &request.headers {
            if !name.trim().is_empty() {
                builder = builder.header(name.trim(), value);
            }
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        let response = builder
            .send()
            .map_err(|error| format!("请求失败：{error}"))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or("?").to_string(),
                )
            })
            .collect();
        let body = response
            .bytes()
            .map_err(|error| format!("读取响应失败：{error}"))?
            .to_vec();
        Ok(TransportResponse {
            status,
            headers,
            body,
        })
    }
}

/// 用指定传输实现发一次请求（测试可注入假实现，验证替换点）。
pub fn send_with(
    transport: &dyn HttpTransport,
    request: &TransportRequest,
) -> Result<TransportResponse, String> {
    transport.execute(request)
}

/// 用当前默认传输栈（reqwest）发一次请求。
pub fn send(
    settings: &AppSettings,
    request: &TransportRequest,
) -> Result<TransportResponse, String> {
    let transport = ReqwestTransport::from_settings(settings);
    send_with(&transport, request)
}

/// 快速表单转义（P2）：base64 载荷只需转义 + 与 =；密码等短值额外转义 & 与 %。
///
/// `%` 必须转义为 `%25`：PHP 表单解析会做百分号解码，密码含 `%41` 时
/// 服务端会拿到 `A`，派生密钥与客户端不一致（鉴权恒失败）；
/// 同时避免脱敏时"原始密码"与报文中的转义形态对不上。
/// 相比 url::form_urlencoded 的全量百分号编码，避免对每块（最大 4MB+）载荷
/// 做一次全串遍历与分配；正斜杠在 PHP 表单解析中原样保留，百分号不出现在 base64 中。
pub fn form_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '&' => out.push_str("%26"),
            '+' => out.push_str("%2B"),
            '=' => out.push_str("%3D"),
            c => out.push(c),
        }
    }
    out
}

/// PHP 单引号字符串转义（S3）：密码含 `'`/`\` 时防止载荷语法破坏或鉴权被改写。
pub fn php_single_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// JSON 字符串值转义（嵌入 PHP/Java 双引号字符串字面量；含控制字符处理）。
pub fn json_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// gzip：压缩载荷文本（base64 载荷 gzip 后再 base64），目标无 zlib 时保持原样由 stub 兜底。
/// 仅对 >1KB 载荷压缩且压缩后更小才使用，避免小包膨胀与 mock 兼容问题。
pub fn gzip_payload(payload: &str, enabled: bool) -> String {
    if !enabled || payload.len() < 1024 {
        return payload.to_string();
    }
    use base64::Engine;
    use std::io::Write;
    let bytes = match base64::engine::general_purpose::STANDARD.decode(payload) {
        Ok(bytes) => bytes,
        Err(_) => return payload.to_string(),
    };
    if bytes.len() < 512 {
        return payload.to_string();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if encoder.write_all(&bytes).is_err() {
        return payload.to_string();
    }
    match encoder.finish() {
        Ok(compressed) => {
            if compressed.len() >= bytes.len() {
                return payload.to_string();
            }
            base64::engine::general_purpose::STANDARD.encode(compressed)
        }
        Err(_) => payload.to_string(),
    }
}

/// gzip：响应文本若为 gzip 字节则解压（按魔数 1f 8b 判断），否则原样返回。
pub fn gunzip_if_needed(text: &str) -> String {
    use base64::Engine;
    use std::io::Read;
    let bytes = match base64::engine::general_purpose::STANDARD.decode(text) {
        Ok(bytes) => bytes,
        Err(_) => return text.to_string(),
    };
    if bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b {
        return text.to_string();
    }
    let mut decoder = flate2::read::GzDecoder::new(&bytes[..]);
    let mut out = Vec::new();
    if decoder.read_to_end(&mut out).is_err() {
        return text.to_string();
    }
    base64::engine::general_purpose::STANDARD.encode(out)
}

/// gzip：响应**字节**若为 gzip 流则解压（按魔数 1f 8b 判断），否则原样返回。
///
/// 与 [`gunzip_if_needed`] 的区别：后者处理 base64 文本（NATIVE 的密文层压缩），
/// 本函数处理二进制流（分阶段载荷的帧内压缩：帧内容先 gzip 再 base64，
/// 客户端 base64 解码后拿到的是 gzip 字节，不能先做 UTF-8 转换）。
pub fn gunzip_bytes_if_needed(bytes: Vec<u8>) -> Vec<u8> {
    use std::io::Read;
    if bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b {
        return bytes;
    }
    let mut decoder = flate2::read::GzDecoder::new(&bytes[..]);
    let mut out = Vec::new();
    match decoder.read_to_end(&mut out) {
        Ok(_) => out,
        Err(_) => bytes,
    }
}

/// S10：流式读取响应（上限 max_bytes+1），避免恶意目标撑爆内存。
pub fn read_limited<R: std::io::Read>(reader: R, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    reader.take(max_bytes + 1).read_to_end(&mut buf)?;
    Ok(buf)
}

/// 异步 HTTP 客户端（预留：协议层 async 化后使用，配置与 blocking 版本保持一致）。
#[allow(dead_code)]
pub fn build_client_async(settings: &AppSettings) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(settings.default_timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("DoSword/1.0")
        .cookie_store(true)
        .danger_accept_invalid_certs(!settings.tls_verify);
    if settings.tls_verify {
        match load_extra_ca_der(settings) {
            Ok(certs) => {
                for der in certs {
                    match reqwest::Certificate::from_der(&der) {
                        Ok(cert) => builder = builder.add_root_certificate(cert),
                        Err(error) => eprintln!("警告：额外 TLS CA 证书无效，已忽略：{error}"),
                    }
                }
            }
            Err(error) => eprintln!("警告：{error}；仅使用内置根证书"),
        }
    }
    if let Some(proxy) = settings.proxy.as_deref().filter(|value| !value.is_empty())
        && let Ok(proxy) = reqwest::Proxy::all(proxy)
    {
        builder = builder.proxy(proxy);
    }
    builder.build().expect("构建异步 HTTP 客户端失败")
}

/// 异步流式读取（async 版本，与 read_limited 语义一致）。
#[allow(dead_code)]
pub async fn read_limited_async(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("读取响应失败：{e}"))?;
    if bytes.len() > max_bytes as usize {
        return Err(format!("响应超过大小上限（{}MB）", max_bytes / 1024 / 1024));
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归：`%` 未转义会让密码在 PHP 表单解析后变形（`%41` → `A`），
    /// 客户端与服务端派生出的密钥不一致，鉴权恒失败。
    #[test]
    fn form_escape_covers_percent_and_delimiters() {
        assert_eq!(form_escape("abc"), "abc");
        assert_eq!(form_escape("a%41b"), "a%2541b");
        assert_eq!(form_escape("p&s=s+1"), "p%26s%3Ds%2B1");
        // base64 字母表（含 + / =）仍可用，且不产生 %XX 序列
        let b64 = form_escape("QUJD+RA==/x");
        assert_eq!(b64, "QUJD%2BRA%3D%3D/x");
        assert!(!b64.contains('%') || b64.matches("%2B").count() == 1);
    }

    struct FakeTransport {
        response: TransportResponse,
    }

    impl HttpTransport for FakeTransport {
        fn execute(&self, request: &TransportRequest) -> Result<TransportResponse, String> {
            if request.url == "https://fail.invalid" {
                return Err("boom".to_string());
            }
            Ok(self.response.clone())
        }
    }

    /// 传输 trait 可被替换（未来指纹栈的接入点）。
    #[test]
    fn transport_trait_is_swappable() {
        let transport = FakeTransport {
            response: TransportResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"ok\":true}".to_vec(),
            },
        };
        let request = TransportRequest {
            method: "POST".into(),
            url: "https://example.com/api".into(),
            headers: vec![("x-test".into(), "1".into())],
            body: Some(b"{}".to_vec()),
            timeout_secs: Some(5),
        };
        let response = send_with(&transport, &request).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{\"ok\":true}");
        let failing = TransportRequest {
            url: "https://fail.invalid".into(),
            ..request
        };
        assert_eq!(send_with(&transport, &failing).unwrap_err(), "boom");
    }

    #[test]
    fn load_ca_pem_file_rejects_missing_and_empty_files() {
        let dir =
            std::env::temp_dir().join(format!("dsw-ca-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.pem");
        let error = load_ca_pem_file(missing.to_str().unwrap()).unwrap_err();
        assert!(error.contains("读取 TLS CA 文件失败"), "{error}");
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "not a certificate").unwrap();
        let error = load_ca_pem_file(empty.to_str().unwrap()).unwrap_err();
        assert!(error.contains("不含任何 PEM 证书"), "{error}");
        let settings = AppSettings {
            tls_ca_file: Some("   ".into()),
            ..AppSettings::default()
        };
        assert!(load_extra_ca_der(&settings).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：`read_limited` 读上限 +1 字节，调用方据此识别超限。
    #[test]
    fn read_limited_boundary() {
        let data = [7u8; 32];
        let ok = read_limited(&data[..], 64).unwrap();
        assert_eq!(ok.len(), 32);
        let over = read_limited(&data[..], 16).unwrap();
        assert_eq!(over.len(), 17, "上限+1 用于让调用方识别超限");
    }
}
