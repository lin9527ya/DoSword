//! LB（负载均衡）亲和状态：捕获并锁定粘性 Cookie / 路由 Header。
//!
//! 探针与载体请求共享同一 `LbAffinity`：响应中的粘性 Cookie（如 JSESSIONID、
//! SERVERID、AWSALB、INGRESSCOOKIE 等）与路由响应头会被记下，后续每次 HTTP
//! 请求（包括 WebSocket Upgrade）都显式回带，使多副本无粘性网关不再把上下行
//! 请求漂移到不同实例。

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;

const MAX_COOKIES: usize = 32;
const MAX_ROUTE_HEADERS: usize = 8;
const MAX_VALUE_BYTES: usize = 512;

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
}

impl LbAffinity {
    pub fn new() -> Self {
        Self::default()
    }

    /// 从响应头（`(name, value)` 列表）捕获粘性 Cookie 与路由头。
    pub fn capture_pairs<S: AsRef<str>>(&self, pairs: &[(S, S)]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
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
                && inner.route_headers.get(&lower).map(String::as_str) != Some(value)
            {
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
        if changed {
            inner.captures = inner.captures.saturating_add(1);
        }
    }

    /// 从 reqwest 响应头捕获。
    pub fn capture_response(&self, headers: &reqwest::header::HeaderMap) {
        let pairs: Vec<(String, String)> = headers
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|text| (name.as_str().to_string(), text.to_string()))
            })
            .collect();
        self.capture_pairs(&pairs);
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
        for (name, value) in &inner.route_headers {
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
        affinity.capture_pairs(&[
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
        affinity.capture_pairs(&[("Set-Cookie", "SERVERID=node-a")]);
        assert_eq!(affinity.snapshot().captures, 1);
        affinity.capture_pairs(&[("Set-Cookie", "SERVERID=node-b")]);
        assert_eq!(
            affinity
                .snapshot()
                .cookies
                .get("SERVERID")
                .map(String::as_str),
            Some("node-b")
        );
        assert_eq!(affinity.snapshot().captures, 2);
    }

    #[test]
    fn cookie_capacity_is_bounded() {
        let affinity = LbAffinity::new();
        for index in 0..(MAX_COOKIES + 4) {
            let name = format!("ROUTEID{index}");
            let header = format!("{name}=c{index}; Path=/");
            affinity.capture_pairs(&[("Set-Cookie", header.as_str())]);
        }
        let snapshot = affinity.snapshot();
        assert_eq!(snapshot.cookies.len(), MAX_COOKIES);
        assert!(snapshot.cookies.contains_key("ROUTEID35"));
    }
}
