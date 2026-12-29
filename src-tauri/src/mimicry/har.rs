//! HAR（浏览器导出的 HTTP Archive）→ [`TrafficProfile`]。
//!
//! 只提取合法路由、Header 名顺序、Content-Type、体积与耗时分布、以及安全白名单
//! Header 的常见取值。Cookie / Authorization / Set-Cookie 等敏感值永不写入画像
//! （Header 名可以出现在顺序列表里，值会被丢弃）。

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::{
    MAX_HEADER_ORDER, MAX_ROUTES, PROFILE_SCHEMA_VERSION, RouteProfile, SAFE_HEADER_NAMES,
    TrafficProfile, distribution, sorted_unique,
};

const MAX_ENTRIES: usize = 5000;

#[derive(Default)]
struct RouteAccumulator {
    count: u32,
    request_content_types: BTreeSet<String>,
    response_content_types: BTreeSet<String>,
    request_sizes: Vec<u64>,
    response_sizes: Vec<u64>,
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn normalize_content_type(raw: &str) -> Option<String> {
    let value = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if value.is_empty() { None } else { Some(value) }
}

fn normalize_http_version(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower == "h2" || lower.starts_with("http/2") {
        Some("h2".to_string())
    } else if lower == "h3" || lower.starts_with("http/3") {
        Some("h3".to_string())
    } else if lower.starts_with("http/1.0") {
        Some("http/1.0".to_string())
    } else if lower.starts_with("http/1.1") {
        Some("http/1.1".to_string())
    } else {
        Some(lower)
    }
}

fn looks_like_id(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    if segment.chars().all(|ch| ch.is_ascii_digit()) {
        return true;
    }
    let parts: Vec<&str> = segment.split('-').collect();
    if parts.len() == 5
        && parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
        && segment
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == '-')
    {
        return true;
    }
    segment.len() >= 16
        && segment.chars().all(|ch| ch.is_ascii_hexdigit())
        && segment.chars().any(|ch| ch.is_ascii_digit())
}

/// 路由路径规范化：去掉查询串、把数字 / UUID / 长十六进制段折叠为 `{id}`。
pub(crate) fn normalize_route_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let kept: Vec<String> = trimmed
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            if looks_like_id(segment) {
                "{id}".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect();
    if kept.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", kept.join("/"))
    }
}

fn request_size(request: &Value) -> u64 {
    let Some(post_data) = request.get("postData") else {
        return 0;
    };
    if let Some(text) = post_data.get("text").and_then(Value::as_str) {
        return text.len() as u64;
    }
    post_data
        .get("params")
        .and_then(Value::as_array)
        .map(|params| {
            params
                .iter()
                .map(|param| {
                    param
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .len()
                        + param
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .len()
                })
                .sum::<usize>() as u64
        })
        .unwrap_or(0)
}

fn response_size(entry: &Value) -> u64 {
    let response = entry.get("response");
    let Some(response) = response else {
        return 0;
    };
    if let Some(content) = response.get("content") {
        if let Some(size) = content.get("size").and_then(Value::as_u64)
            && size > 0
        {
            return size;
        }
        if let Some(text) = content.get("text").and_then(Value::as_str) {
            return text.len() as u64;
        }
    }
    response
        .get("bodySize")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// 解析 HAR 文本，返回确定性 [`TrafficProfile`]。
pub fn parse_har(content: &str) -> Result<TrafficProfile, String> {
    let root: Value =
        serde_json::from_str(content).map_err(|error| format!("HAR 不是合法 JSON：{error}"))?;
    let entries = root
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| "HAR 缺少 log.entries 数组".to_string())?;
    if entries.is_empty() {
        return Err("HAR 中没有可用的请求条目".to_string());
    }
    if entries.len() > MAX_ENTRIES {
        return Err(format!("HAR 条目过多（上限 {MAX_ENTRIES}）"));
    }

    let mut host: Option<String> = None;
    let mut http_versions: BTreeSet<String> = BTreeSet::new();
    let mut header_positions: HashMap<String, (f64, u64, usize)> = HashMap::new();
    let mut header_seen = 0usize;
    let mut safe_header_values: HashMap<String, HashMap<String, u64>> = HashMap::new();
    let mut request_content_types: BTreeSet<String> = BTreeSet::new();
    let mut response_content_types: BTreeSet<String> = BTreeSet::new();
    let mut request_sizes: Vec<u64> = Vec::new();
    let mut response_sizes: Vec<u64> = Vec::new();
    let mut timings: Vec<u64> = Vec::new();
    let mut routes: HashMap<(String, String), RouteAccumulator> = HashMap::new();
    let mut parsed_entries = 0usize;

    for entry in entries {
        let Some(request) = entry.get("request") else {
            continue;
        };
        let Some(url_text) = request.get("url").and_then(Value::as_str) else {
            continue;
        };
        let Ok(url) = url::Url::parse(url_text) else {
            continue;
        };
        parsed_entries += 1;
        if host.is_none() {
            host = url.host_str().map(str::to_string);
        }
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let path = normalize_route_path(url.path());

        for version_source in [
            request.get("httpVersion"),
            entry
                .get("response")
                .and_then(|response| response.get("httpVersion")),
        ] {
            if let Some(raw) = version_source.and_then(Value::as_str)
                && let Some(version) = normalize_http_version(raw)
            {
                http_versions.insert(version);
            }
        }

        let mut request_content_type: Option<String> = None;
        if let Some(headers) = request.get("headers").and_then(Value::as_array) {
            for (index, header) in headers.iter().enumerate() {
                let Some(name) = header.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let lowered = name.trim().to_ascii_lowercase();
                if lowered.is_empty() {
                    continue;
                }
                let stat = header_positions.entry(lowered.clone()).or_insert_with(|| {
                    let seen = header_seen;
                    header_seen += 1;
                    (0.0, 0, seen)
                });
                stat.0 += index as f64;
                stat.1 += 1;
                let Some(value) = header.get("value").and_then(Value::as_str) else {
                    continue;
                };
                if lowered == "content-type"
                    && let Some(content_type) = normalize_content_type(value)
                {
                    request_content_type = Some(content_type.clone());
                    request_content_types.insert(content_type.clone());
                }
                if SAFE_HEADER_NAMES.contains(&lowered.as_str()) {
                    let counter = safe_header_values.entry(lowered).or_default();
                    *counter.entry(truncate(value.trim(), 512)).or_insert(0) += 1;
                }
            }
        }

        let mut response_content_type: Option<String> = None;
        if let Some(raw) = entry
            .pointer("/response/content/mimeType")
            .and_then(Value::as_str)
            && let Some(content_type) = normalize_content_type(raw)
        {
            response_content_type = Some(content_type.clone());
            response_content_types.insert(content_type.clone());
        }

        let req_size = request_size(request);
        let resp_size = response_size(entry);
        request_sizes.push(req_size);
        response_sizes.push(resp_size);
        if let Some(time) = entry
            .get("time")
            .and_then(|value| value.as_f64().or_else(|| value.as_u64().map(|n| n as f64)))
            && time > 0.0
        {
            timings.push(time.round() as u64);
        }

        let accumulator = routes.entry((method, path)).or_default();
        accumulator.count += 1;
        if let Some(content_type) = request_content_type {
            accumulator.request_content_types.insert(content_type);
        }
        if let Some(content_type) = response_content_type {
            accumulator.response_content_types.insert(content_type);
        }
        accumulator.request_sizes.push(req_size);
        accumulator.response_sizes.push(resp_size);
    }

    if parsed_entries == 0 {
        return Err("HAR 中没有含合法 request.url 的条目".to_string());
    }

    let mut ordered: Vec<(f64, usize, String)> = header_positions
        .iter()
        .map(|(name, (sum, count, first))| (sum / (*count as f64).max(1.0), *first, name.clone()))
        .collect();
    ordered.sort_by(|left, right| {
        left.0
            .partial_cmp(&right.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(left.1.cmp(&right.1))
    });
    let header_order: Vec<String> = ordered
        .into_iter()
        .map(|(_, _, name)| name)
        .take(MAX_HEADER_ORDER)
        .collect();

    let mut default_headers: Vec<(String, String)> = Vec::new();
    for name in &header_order {
        if let Some(values) = safe_header_values.get(name)
            && let Some((value, _)) = values
                .iter()
                .max_by(|left, right| left.1.cmp(right.1).then(left.0.cmp(right.0)))
        {
            default_headers.push((name.clone(), value.clone()));
        }
    }
    let user_agent = default_headers
        .iter()
        .find(|(name, _)| name == "user-agent")
        .map(|(_, value)| value.clone());

    let mut route_profiles: Vec<RouteProfile> = routes
        .into_iter()
        .map(|((method, path), accumulator)| {
            let average = |values: &[u64]| -> u64 {
                if values.is_empty() {
                    0
                } else {
                    values.iter().sum::<u64>() / values.len() as u64
                }
            };
            RouteProfile {
                method,
                path,
                weight: accumulator.count,
                request_content_types: accumulator.request_content_types.into_iter().collect(),
                response_content_types: accumulator.response_content_types.into_iter().collect(),
                avg_request_bytes: average(&accumulator.request_sizes),
                avg_response_bytes: average(&accumulator.response_sizes),
            }
        })
        .collect();
    route_profiles.sort_by(|left, right| {
        right
            .weight
            .cmp(&left.weight)
            .then(left.method.cmp(&right.method))
            .then(left.path.cmp(&right.path))
    });
    let mut notes = vec![format!("来源：HAR，解析 {parsed_entries} 条请求")];
    if route_profiles.len() > MAX_ROUTES {
        notes.push(format!("路由数超过 {MAX_ROUTES}，已按权重截断"));
        route_profiles.truncate(MAX_ROUTES);
    }

    Ok(TrafficProfile {
        schema_version: PROFILE_SCHEMA_VERSION,
        source: "har".to_string(),
        host,
        http_versions: sorted_unique(http_versions),
        user_agent,
        header_order,
        default_headers,
        request_content_types: sorted_unique(request_content_types),
        response_content_types: sorted_unique(response_content_types),
        request_sizes: distribution(&request_sizes),
        response_sizes: distribution(&response_sizes),
        timing_ms: distribution(&timings),
        routes: route_profiles,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_har() -> String {
        let entries = vec![
            json!({
                "time": 85.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/api/items/123?page=1",
                    "httpVersion": "h2",
                    "headers": [
                        { "name": "Host", "value": "api.example.com" },
                        { "name": "User-Agent", "value": "Mozilla/5.0 Chrome/131" },
                        { "name": "Accept", "value": "application/json" },
                        { "name": "Authorization", "value": "Bearer secret-token" },
                        { "name": "Cookie", "value": "sid=abc123" }
                    ]
                },
                "response": {
                    "status": 200,
                    "content": { "mimeType": "application/json; charset=utf-8", "size": 120 }
                }
            }),
            json!({
                "time": 95.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/api/items/456?page=2",
                    "httpVersion": "h2",
                    "headers": [
                        { "name": "Host", "value": "api.example.com" },
                        { "name": "User-Agent", "value": "Mozilla/5.0 Chrome/131" },
                        { "name": "Accept", "value": "application/json" },
                        { "name": "Authorization", "value": "Bearer secret-token" },
                        { "name": "Cookie", "value": "sid=abc123" }
                    ]
                },
                "response": {
                    "status": 200,
                    "content": { "mimeType": "application/json", "size": 200 }
                }
            }),
            json!({
                "time": 150.0,
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/api/orders",
                    "httpVersion": "h2",
                    "headers": [
                        { "name": "Host", "value": "api.example.com" },
                        { "name": "User-Agent", "value": "Mozilla/5.0 Chrome/131" },
                        { "name": "Content-Type", "value": "application/json; charset=utf-8" },
                        { "name": "Authorization", "value": "Bearer secret-token" }
                    ],
                    "postData": { "text": "{\"a\":1}" }
                },
                "response": {
                    "status": 201,
                    "content": { "mimeType": "application/json", "size": 50 }
                }
            }),
        ];
        serde_json::to_string(&json!({ "log": { "entries": entries } })).unwrap()
    }

    #[test]
    fn har_compiles_routes_and_distributions() {
        let profile = parse_har(&sample_har()).unwrap();
        assert_eq!(profile.source, "har");
        assert_eq!(profile.host.as_deref(), Some("api.example.com"));
        assert_eq!(profile.http_versions, vec!["h2"]);
        assert_eq!(profile.routes.len(), 2);
        assert_eq!(profile.routes[0].method, "GET");
        assert_eq!(profile.routes[0].path, "/api/items/{id}");
        assert_eq!(profile.routes[0].weight, 2);
        assert_eq!(profile.routes[1].method, "POST");
        assert_eq!(profile.routes[1].path, "/api/orders");
        assert!(
            profile
                .request_content_types
                .contains(&"application/json".to_string())
        );
        assert!(
            profile
                .response_content_types
                .contains(&"application/json".to_string())
        );
        let request_sizes = profile.request_sizes.unwrap();
        assert_eq!(request_sizes.count, 3);
        assert_eq!(request_sizes.max, 7);
        let response_sizes = profile.response_sizes.unwrap();
        assert_eq!(response_sizes.max, 200);
        assert_eq!(response_sizes.p95, 200);
        let timing = profile.timing_ms.unwrap();
        assert_eq!(timing.count, 3);
        assert_eq!(timing.max, 150);
        assert_eq!(timing.p50, 95);
    }

    #[test]
    fn har_keeps_header_order_but_drops_sensitive_values() {
        let profile = parse_har(&sample_har()).unwrap();
        assert_eq!(profile.header_order[0], "host");
        assert!(profile.header_order.contains(&"authorization".to_string()));
        assert!(profile.header_order.contains(&"cookie".to_string()));
        let serialized = serde_json::to_string(&profile).unwrap();
        assert!(
            !serialized.contains("secret-token"),
            "Authorization 值不得入画像"
        );
        assert!(!serialized.contains("sid=abc123"), "Cookie 值不得入画像");
        let default_names: Vec<&str> = profile
            .default_headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(default_names.contains(&"user-agent"));
        assert!(!default_names.contains(&"authorization"));
        assert_eq!(
            profile.user_agent.as_deref(),
            Some("Mozilla/5.0 Chrome/131")
        );
    }

    #[test]
    fn har_rejects_empty_or_malformed_input() {
        assert!(parse_har("{not json").is_err());
        assert!(parse_har(r#"{"log":{"entries":[]}}"#).is_err());
        assert!(parse_har(r#"{"foo":1}"#).is_err());
    }

    #[test]
    fn route_normalization_collapses_ids() {
        assert_eq!(normalize_route_path("/api/items/123"), "/api/items/{id}");
        assert_eq!(
            normalize_route_path("/api/items/550e8400-e29b-41d4-a716-446655440000"),
            "/api/items/{id}"
        );
        assert_eq!(
            normalize_route_path("/api/abcdef1234567890/x"),
            "/api/{id}/x"
        );
        assert_eq!(normalize_route_path("/"), "/");
        assert_eq!(normalize_route_path(""), "/");
    }
}
