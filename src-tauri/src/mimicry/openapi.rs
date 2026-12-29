//! OpenAPI / Swagger 文档 → [`TrafficProfile`]。
//!
//! 只取合法路由（路径 + 方法）与声明过的 Content-Type；没有真实流量样本，
//! 因此体积 / 耗时分布为空，供信道拟态先拿到「路由白名单」。

use std::collections::BTreeSet;

use serde_json::Value;

use super::har::normalize_route_path;
use super::{MAX_ROUTES, PROFILE_SCHEMA_VERSION, RouteProfile, TrafficProfile, sorted_unique};

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

fn normalize_content_type(raw: &str) -> Option<String> {
    let value = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if value.is_empty() { None } else { Some(value) }
}

fn collect_content_types(node: Option<&Value>, target: &mut BTreeSet<String>) {
    if let Some(content) = node.and_then(Value::as_object) {
        for key in content.keys() {
            if let Some(normalized) = normalize_content_type(key) {
                target.insert(normalized);
            }
        }
    }
}

/// 解析 OpenAPI 3 / Swagger 2 文档（支持 JSON 与 YAML）。
pub fn parse_openapi(content: &str) -> Result<TrafficProfile, String> {
    let root: Value = match serde_json::from_str(content) {
        Ok(value) => value,
        Err(_) => serde_yaml::from_str(content)
            .map_err(|error| format!("OpenAPI 不是合法 JSON/YAML：{error}"))?,
    };
    let Some(object) = root.as_object() else {
        return Err("OpenAPI 文档根节点必须是对象".to_string());
    };
    let version_label = object
        .get("openapi")
        .or_else(|| object.get("swagger"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let Some(paths) = object.get("paths").and_then(Value::as_object) else {
        return Err("OpenAPI 文档缺少 paths 对象".to_string());
    };
    if paths.is_empty() {
        return Err("OpenAPI paths 为空".to_string());
    }

    let host = object
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(|server| server.get("url"))
        .and_then(Value::as_str)
        .and_then(|url| url::Url::parse(url).ok())
        .and_then(|url| url.host_str().map(str::to_string))
        .or_else(|| {
            object
                .get("host")
                .and_then(Value::as_str)
                .map(str::to_string)
        });

    let mut routes: Vec<RouteProfile> = Vec::new();
    let mut request_content_types: BTreeSet<String> = BTreeSet::new();
    let mut response_content_types: BTreeSet<String> = BTreeSet::new();
    let mut path_keys: Vec<&String> = paths.keys().collect();
    path_keys.sort();
    let mut truncated = false;

    'paths: for path_key in path_keys {
        let Some(path_item) = paths.get(path_key).and_then(Value::as_object) else {
            continue;
        };
        let normalized_path = normalize_route_path(path_key);
        for method in METHODS {
            let Some(operation) = path_item.get(*method).and_then(Value::as_object) else {
                continue;
            };
            let mut route_request_types: BTreeSet<String> = BTreeSet::new();
            let mut route_response_types: BTreeSet<String> = BTreeSet::new();
            collect_content_types(
                operation
                    .get("requestBody")
                    .and_then(|body| body.get("content")),
                &mut route_request_types,
            );
            if let Some(responses) = operation.get("responses").and_then(Value::as_object) {
                for response in responses.values() {
                    collect_content_types(response.get("content"), &mut route_response_types);
                }
            }
            request_content_types.extend(route_request_types.iter().cloned());
            response_content_types.extend(route_response_types.iter().cloned());
            routes.push(RouteProfile {
                method: method.to_ascii_uppercase(),
                path: normalized_path.clone(),
                weight: 1,
                request_content_types: route_request_types.into_iter().collect(),
                response_content_types: route_response_types.into_iter().collect(),
                avg_request_bytes: 0,
                avg_response_bytes: 0,
            });
            if routes.len() >= MAX_ROUTES {
                truncated = true;
                break 'paths;
            }
        }
    }
    if routes.is_empty() {
        return Err("OpenAPI 中没有可用的路径 / 方法".to_string());
    }
    routes.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.method.cmp(&right.method))
    });

    let mut notes = vec![format!(
        "来源：OpenAPI {version_label}，解析 {} 条路由",
        routes.len()
    )];
    if truncated {
        notes.push(format!("路由数超过 {MAX_ROUTES}，已截断"));
    }

    Ok(TrafficProfile {
        schema_version: PROFILE_SCHEMA_VERSION,
        source: "openapi".to_string(),
        host,
        http_versions: Vec::new(),
        user_agent: None,
        header_order: Vec::new(),
        default_headers: Vec::new(),
        request_content_types: sorted_unique(request_content_types),
        response_content_types: sorted_unique(response_content_types),
        request_sizes: None,
        response_sizes: None,
        timing_ms: None,
        routes,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_YAML: &str = r#"
openapi: 3.0.3
servers:
  - url: https://api.example.com/v1
paths:
  /pets:
    get:
      responses:
        "200":
          content:
            application/json:
              schema: { type: array }
    post:
      requestBody:
        content:
          application/json:
            schema: { type: object }
      responses:
        "201":
          content:
            application/json: {}
  /pets/{petId}:
    get:
      responses:
        "200":
          content:
            application/json: {}
"#;

    #[test]
    fn openapi_yaml_yields_routes_and_content_types() {
        let profile = parse_openapi(SAMPLE_YAML).unwrap();
        assert_eq!(profile.source, "openapi");
        assert_eq!(profile.host.as_deref(), Some("api.example.com"));
        assert_eq!(profile.routes.len(), 3);
        assert!(
            profile
                .routes
                .iter()
                .any(|route| route.method == "POST" && route.path == "/pets")
        );
        let post = profile
            .routes
            .iter()
            .find(|route| route.method == "POST")
            .unwrap();
        assert_eq!(post.request_content_types, vec!["application/json"]);
        assert_eq!(post.response_content_types, vec!["application/json"]);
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
        assert!(profile.request_sizes.is_none());
    }

    #[test]
    fn openapi_json_is_supported() {
        let json = r#"{
          "openapi": "3.1.0",
          "paths": {
            "/health": { "get": { "responses": { "200": { "content": { "text/plain": {} } } } } }
          }
        }"#;
        let profile = parse_openapi(json).unwrap();
        assert_eq!(profile.routes.len(), 1);
        assert_eq!(profile.routes[0].method, "GET");
        assert_eq!(profile.response_content_types, vec!["text/plain"]);
    }

    #[test]
    fn openapi_rejects_invalid_documents() {
        assert!(parse_openapi("not: [valid").is_err());
        assert!(parse_openapi(r#"{"openapi":"3.0.0"}"#).is_err());
        assert!(parse_openapi(r#"{"openapi":"3.0.0","paths":{}}"#).is_err());
    }
}
