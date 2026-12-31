//! LB（负载均衡）亲和状态：捕获并锁定粘性 Cookie / 路由 Header。
//!
//! 探针与载体请求共享同一 `LbAffinity`：响应中的粘性 Cookie（如 JSESSIONID、
//! SERVERID、AWSALB、INGRESSCOOKIE 等）与路由响应头会被记下，后续每次 HTTP
//! 请求（包括 WebSocket Upgrade）都显式回带，使多副本无粘性网关不再把上下行
//! 请求漂移到不同实例。

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

const MAX_COOKIES: usize = 32;
const MAX_ROUTE_HEADERS: usize = 8;
const MAX_VALUE_BYTES: usize = 512;

/// 结构化错误前缀：LB 路由到的实例已变化或目标侧常驻状态丢失。
pub const INSTANCE_LOST_CODE: &str = "INSTANCE_LOST";

/// LB 节点失联诊断信息（`CarrierHealth.instance_lost` 与结构化错误载体）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LbInstanceLost {
    /// 发生变化的身份标记（如 `header:x-lb-route` / `cookie:serverid` / `daemon:...`）。
    pub marker: String,
    pub previous: String,
    pub current: String,
}

impl LbInstanceLost {
    /// 统一的 `INSTANCE_LOST: ...` 错误文本（上层按前缀识别并快速清理逻辑流）。
    pub fn as_error(&self) -> String {
        format!(
            "{INSTANCE_LOST_CODE}: LB 实例切换或状态丢失（{}: {} -> {}）",
            self.marker, self.previous, self.current
        )
    }
}

/// 判断错误是否为结构化 `INSTANCE_LOST`。
pub fn is_instance_lost_error(error: &str) -> bool {
    error.starts_with(INSTANCE_LOST_CODE)
}

/// 仅把稳定的节点标识 Cookie 视为身份标记；会话 Cookie 与 AWSALB 轮转值不参与漂移判定。
fn is_identity_cookie_name(lower: &str) -> bool {
    matches!(
        lower,
        "serverid" | "routeid" | "sticky" | "stickyroute" | "affinity" | "lb"
    ) || lower.starts_with("bigipserver")
        || lower.starts_with("nsc_")
        || lower.contains("route")
        || lower.contains("sticky")
        || lower.contains("affinity")
        || lower.contains("ingress")
}

/// 可作为 LB 亲和标记的响应头（小写比较）。
const ROUTE_RESPONSE_HEADERS: &[&str] = &[
    "x-lb-route",
    "x-route",
    "x-server-id",
    "x-backend",
    "x-backend-node",
    "x-upstream",
    "x-affinity",
    "x-dsw-route",
    "x-dsw-mesh-node",
];

fn is_sticky_cookie_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "jsessionid"
            | "serverid"
            | "awsalb"
            | "awsalbcors"
            | "ingresscookie"
            | "routeid"
            | "sticky"
            | "stickyroute"
            | "phpsessid"
            | "aspnetsessionid"
            | "connect.sid"
            | "affinity"
            | "lb"
    ) || lower.starts_with("bigipserver")
        || lower.starts_with("nsc_")
        || lower.contains("route")
        || lower.contains("sticky")
        || lower.contains("affinity")
        || lower.contains("ingress")
        || lower.contains("awsalb")
}

#[derive(Debug, Default, Clone)]
struct Inner {
    cookies: BTreeMap<String, String>,
    route_headers: BTreeMap<String, String>,
    captures: u64,
    /// 首次观测到的节点身份标记（不随漂移更新）。
    pins: BTreeMap<String, String>,
    /// 首次观测到的节点漂移 / 常驻状态丢失诊断。
    instance_lost: Option<LbInstanceLost>,
}

fn observe_identity_pin(inner: &mut Inner, key: String, value: &str) {
    match inner.pins.get(&key) {
        Some(previous) if previous != value => {
            if inner.instance_lost.is_none() {
                inner.instance_lost = Some(LbInstanceLost {
                    marker: key,
                    previous: previous.clone(),
                    current: value.to_string(),
                });
            }
        }
        Some(_) => {}
        None => {
            inner.pins.insert(key, value.to_string());
        }
    }
}

/// LB 亲和快照（供测试 / 诊断展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LbAffinitySnapshot {
    pub cookies: BTreeMap<String, String>,
    pub route_headers: BTreeMap<String, String>,
    pub captures: u64,
}

#[derive(Debug, Default)]
pub struct LbAffinity {
    inner: Mutex<Inner>,
    /// 是否启用跨 Pod Mesh Relay owner 头（`X-DSW-Mesh-Node`）的捕获/回带（默认关闭）。
    mesh_enabled: AtomicBool,
}

impl LbAffinity {
    pub fn new() -> Self {
        Self::default()
    }

    /// 开启/关闭 Mesh Relay owner 头捕获与回带（需控制面策略 `tunnel.mesh_relay` 放行）。
    pub fn set_mesh_relay_enabled(&self, enabled: bool) {
        self.mesh_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn mesh_relay_enabled(&self) -> bool {
        self.mesh_enabled.load(Ordering::SeqCst)
    }

    /// 捕获粘性 Cookie 与路由头，并返回已观测到的节点失联诊断（若有）。
    pub fn capture_pairs_checked<S: AsRef<str>>(&self, pairs: &[(S, S)]) -> Option<LbInstanceLost> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let mut changed = false;
        for (name, value) in pairs {
            let name = name.as_ref();
            let value = value.as_ref().trim();
            if value.is_empty() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower == "set-cookie" {
                let first = value.split(';').next().unwrap_or("").trim();
                if let Some((cookie_name, cookie_value)) = first.split_once('=') {
                    let cookie_name = cookie_name.trim();
                    let cookie_value = cookie_value.trim();
                    if cookie_name.is_empty()
                        || cookie_value.is_empty()
                        || cookie_value.len() > MAX_VALUE_BYTES
                        || !is_sticky_cookie_name(cookie_name)
                    {
                        continue;
                    }
                    let cookie_lower = cookie_name.to_ascii_lowercase();
                    if is_identity_cookie_name(&cookie_lower) {
                        observe_identity_pin(
                            &mut inner,
                            format!("cookie:{cookie_lower}"),
                            cookie_value,
                        );
                    }
                    if inner.cookies.get(cookie_name).map(String::as_str) != Some(cookie_value) {
                        if inner.cookies.len() >= MAX_COOKIES
                            && !inner.cookies.contains_key(cookie_name)
                            && let Some(first_key) = inner.cookies.keys().next().cloned()
                        {
                            inner.cookies.remove(&first_key);
                        }
                        inner
                            .cookies
                            .insert(cookie_name.to_string(), cookie_value.to_string());
                        changed = true;
                    }
                }
            } else if ROUTE_RESPONSE_HEADERS.contains(&lower.as_str())
                && value.len() <= MAX_VALUE_BYTES
                && !(lower == "x-dsw-mesh-node" && !self.mesh_enabled.load(Ordering::SeqCst))
            {
                observe_identity_pin(&mut inner, format!("header:{lower}"), value);
                if inner.route_headers.get(&lower).map(String::as_str) != Some(value) {
                    if inner.route_headers.len() >= MAX_ROUTE_HEADERS
                        && !inner.route_headers.contains_key(&lower)
                        && let Some(first_key) = inner.route_headers.keys().next().cloned()
                    {
                        inner.route_headers.remove(&first_key);
                    }
                    inner.route_headers.insert(lower, value.to_string());
                    changed = true;
                }
            }
        }
        if changed {
            inner.captures = inner.captures.saturating_add(1);
        }
        inner.instance_lost.clone()
    }

    /// 从 reqwest 响应头捕获，并返回已观测到的节点失联诊断（若有）。
    pub fn capture_response_checked(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<LbInstanceLost> {
        let pairs: Vec<(String, String)> = headers
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|text| (name.as_str().to_string(), text.to_string()))
            })
            .collect();
        self.capture_pairs_checked(&pairs)
    }

    /// 记录非 HTTP 头来源的实例失联（如常驻 daemon 503/409），已有记录时保留首次诊断。
    pub fn report_instance_lost(
        &self,
        marker: &str,
        previous: &str,
        current: &str,
    ) -> Option<LbInstanceLost> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        if inner.instance_lost.is_none() {
            inner.instance_lost = Some(LbInstanceLost {
                marker: marker.to_string(),
                previous: previous.to_string(),
                current: current.to_string(),
            });
        }
        inner.instance_lost.clone()
    }

    /// 当前实例失联诊断（供健康检查 / 上层快速失败）。
    pub fn instance_lost(&self) -> Option<LbInstanceLost> {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.instance_lost.clone())
    }

    /// 清除实例失联诊断（测试或人工重置载体重连前使用）。
    pub fn clear_instance_lost(&self) -> Option<LbInstanceLost> {
        self.inner
            .lock()
            .ok()
            .and_then(|mut inner| inner.instance_lost.take())
    }

    /// 重置全部 LB 亲和状态、身份 pin 与失联诊断（显式重绑新实例前调用）。
    pub fn reset(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            *inner = Inner::default();
        }
    }

    /// 生成需要回带的请求头列表（Cookie + 路由头）。
    pub fn header_pairs(&self) -> Vec<(String, String)> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let safe = |value: &str| !value.contains(['\r', '\n']);
        if !inner.cookies.is_empty() {
            let cookie = inner
                .cookies
                .iter()
                .filter(|(name, value)| safe(name) && safe(value))
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            if !cookie.is_empty() {
                out.push(("Cookie".to_string(), cookie));
            }
        }
        let mesh_enabled = self.mesh_enabled.load(Ordering::SeqCst);
        for (name, value) in &inner.route_headers {
            if name == "x-dsw-mesh-node" && !mesh_enabled {
                continue;
            }
            if safe(name) && safe(value) {
                out.push((name.clone(), value.clone()));
            }
        }
        out
    }

    pub fn snapshot(&self) -> LbAffinitySnapshot {
        let Ok(inner) = self.inner.lock() else {
            return LbAffinitySnapshot {
                cookies: BTreeMap::new(),
                route_headers: BTreeMap::new(),
                captures: 0,
            };
        };
        LbAffinitySnapshot {
            cookies: inner.cookies.clone(),
            route_headers: inner.route_headers.clone(),
            captures: inner.captures,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_only_sticky_cookies_and_route_headers() {
        let affinity = LbAffinity::new();
        let _ = affinity.capture_pairs_checked(&[
            ("Set-Cookie", "SERVERID=node-a; Path=/; HttpOnly"),
            ("set-cookie", "JSESSIONID=abc123; Path=/"),
            ("Set-Cookie", "theme=dark; Path=/"),
            ("X-LB-Route", "pod-7"),
            ("X-Other", "ignored"),
        ]);
        let snapshot = affinity.snapshot();
        assert_eq!(
            snapshot.cookies.get("SERVERID").map(String::as_str),
            Some("node-a")
        );
        assert_eq!(
            snapshot.cookies.get("JSESSIONID").map(String::as_str),
            Some("abc123")
        );
        assert!(!snapshot.cookies.contains_key("theme"));
        assert_eq!(
            snapshot.route_headers.get("x-lb-route").map(String::as_str),
            Some("pod-7")
        );
        assert_eq!(snapshot.captures, 1);

        let headers = affinity.header_pairs();
        assert!(headers.iter().any(|(name, value)| {
            name == "Cookie"
                && value.contains("SERVERID=node-a")
                && value.contains("JSESSIONID=abc123")
        }));
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "x-lb-route" && value == "pod-7")
        );

        // 相同值重复捕获不增加 captures，新值更新快照。
        let _ = affinity.capture_pairs_checked(&[("Set-Cookie", "SERVERID=node-a")]);
        assert_eq!(affinity.snapshot().captures, 1);
        let _ = affinity.capture_pairs_checked(&[("Set-Cookie", "SERVERID=node-b")]);
        assert_eq!(
            affinity
                .snapshot()
                .cookies
                .get("SERVERID")
                .map(String::as_str),
            Some("node-b")
        );
        assert_eq!(affinity.snapshot().captures, 2);
        let lost = affinity
            .instance_lost()
            .expect("SERVERID 变化应记为实例失联");
        assert_eq!(lost.marker, "cookie:serverid");
        assert_eq!(lost.previous, "node-a");
        assert_eq!(lost.current, "node-b");
        assert!(lost.as_error().starts_with("INSTANCE_LOST"));
        assert!(is_instance_lost_error(&lost.as_error()));
        assert!(affinity.clear_instance_lost().is_some());
        assert!(affinity.instance_lost().is_none());

        // reset 清空全部亲和标记、pin 与诊断，随后可固定新节点身份。
        affinity.reset();
        let fresh = affinity.snapshot();
        assert!(fresh.cookies.is_empty() && fresh.route_headers.is_empty() && fresh.captures == 0);
        assert!(
            affinity
                .capture_pairs_checked(&[("X-LB-Route", "pod-9")])
                .is_none()
        );
        assert_eq!(
            affinity
                .snapshot()
                .route_headers
                .get("x-lb-route")
                .map(String::as_str),
            Some("pod-9")
        );
    }

    #[test]
    fn detects_node_identity_drift_and_ignores_session_cookies() {
        let affinity = LbAffinity::new();
        assert!(
            affinity
                .capture_pairs_checked(&[
                    ("Set-Cookie", "PHPSESSID=s1; Path=/"),
                    ("Set-Cookie", "AWSALB=rot1; Path=/"),
                    ("Set-Cookie", "SERVERID=node-A; Path=/"),
                    ("X-LB-Route", "pod-1"),
                ])
                .is_none()
        );
        // 会话 Cookie / AWSALB 轮转值及缺失路由头均不触发漂移。
        assert!(
            affinity
                .capture_pairs_checked(&[
                    ("Set-Cookie", "PHPSESSID=s2; Path=/"),
                    ("Set-Cookie", "AWSALB=rot2; Path=/"),
                ])
                .is_none()
        );
        let lost = affinity
            .capture_pairs_checked(&[("X-LB-Route", "pod-2")])
            .expect("路由头变化应触发 INSTANCE_LOST");
        assert_eq!(lost.marker, "header:x-lb-route");
        assert_eq!(lost.previous, "pod-1");
        assert_eq!(lost.current, "pod-2");
        assert!(lost.as_error().contains("header:x-lb-route"));
        // 已失联状态会被后续捕获保持返回，直到显式清除。
        assert!(
            affinity
                .capture_pairs_checked(&[("Set-Cookie", "SERVERID=node-A")])
                .is_some()
        );

        let daemon = LbAffinity::new();
        let reported = daemon
            .report_instance_lost("daemon:status", "running", "DAEMON_UNAVAILABLE")
            .expect("应记录 daemon 失联");
        assert_eq!(reported.current, "DAEMON_UNAVAILABLE");
        assert!(reported.as_error().starts_with("INSTANCE_LOST"));
    }

    #[test]
    fn mesh_owner_header_is_gated_by_policy_switch() {
        let affinity = LbAffinity::new();
        assert!(!affinity.mesh_relay_enabled());
        let _ = affinity.capture_pairs_checked(&[("X-DSW-Mesh-Node", "pod-a")]);
        assert!(affinity.snapshot().route_headers.is_empty());
        assert!(
            !affinity
                .header_pairs()
                .iter()
                .any(|(name, _)| name == "x-dsw-mesh-node")
        );

        affinity.set_mesh_relay_enabled(true);
        let _ = affinity.capture_pairs_checked(&[("X-DSW-Mesh-Node", "pod-a")]);
        assert_eq!(
            affinity
                .snapshot()
                .route_headers
                .get("x-dsw-mesh-node")
                .map(String::as_str),
            Some("pod-a")
        );
        assert!(
            affinity
                .header_pairs()
                .iter()
                .any(|(name, value)| name == "x-dsw-mesh-node" && value == "pod-a")
        );
        affinity.set_mesh_relay_enabled(false);
        assert!(
            !affinity
                .header_pairs()
                .iter()
                .any(|(name, _)| name == "x-dsw-mesh-node")
        );
    }

    #[test]
    fn cookie_capacity_is_bounded() {
        let affinity = LbAffinity::new();
        for index in 0..(MAX_COOKIES + 4) {
            let name = format!("ROUTEID{index}");
            let header = format!("{name}=c{index}; Path=/");
            let _ = affinity.capture_pairs_checked(&[("Set-Cookie", header.as_str())]);
        }
        let snapshot = affinity.snapshot();
        assert_eq!(snapshot.cookies.len(), MAX_COOKIES);
        assert!(snapshot.cookies.contains_key("ROUTEID35"));
    }
}
