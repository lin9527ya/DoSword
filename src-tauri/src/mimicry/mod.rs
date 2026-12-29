//! P4 信道拟态（Spike 阶段）。
//!
//! 本模块先把「流量画像 → 拟态计划」的确定性部分落地：
//! - [`har`] / [`openapi`]：从目标真实流量样本编译 [`TrafficProfile`]
//!   （合法路由、Header 顺序、Content-Type、体积与耗时分布）；
//! - [`shape`]：按画像做抖动（泊松/均匀）、加权路由轮转、按目标体积分布
//!   自适应分片；
//! - [`fingerprint`]：Chrome 基线指纹规格与当前传输栈能力报告（用于 §1.1 的
//!   复评门槛，不做虚假承诺）。
//!
//! 服务端「验签失败静默透传」只在协议层（stub 侧）另有接口预留，本模块不涉及。

pub mod fingerprint;
pub mod har;
pub mod openapi;
pub mod shape;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::AppState;

/// 画像契约版本。
pub const PROFILE_SCHEMA_VERSION: u32 = 1;
/// 单次导入最多保留的路由数。
pub const MAX_ROUTES: usize = 200;
/// Header 顺序最多保留的条目数。
pub const MAX_HEADER_ORDER: usize = 32;
/// 安全 Header 白名单：只有这些 Header 的值会被写入画像（其余只保留名字）。
pub const SAFE_HEADER_NAMES: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "upgrade-insecure-requests",
    "priority",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SizeDistribution {
    pub count: u64,
    pub min: u64,
    pub p50: u64,
    pub p95: u64,
    pub max: u64,
    pub mean: u64,
}

pub(crate) fn distribution(values: &[u64]) -> Option<SizeDistribution> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let count = sorted.len();
    let pick = |quantile: f64| -> u64 {
        let index = ((count as f64 * quantile).ceil() as usize)
            .saturating_sub(1)
            .min(count - 1);
        sorted[index]
    };
    let sum: u128 = sorted.iter().map(|value| *value as u128).sum();
    Some(SizeDistribution {
        count: count as u64,
        min: sorted[0],
        p50: pick(0.5),
        p95: pick(0.95),
        max: *sorted.last().unwrap_or(&0),
        mean: (sum / count as u128) as u64,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RouteProfile {
    pub method: String,
    /// 规范化路由路径（ID 段折叠为 `{id}`，不含查询串）。
    pub path: String,
    /// 观测次数（OpenAPI 导入为 1）。
    pub weight: u32,
    pub request_content_types: Vec<String>,
    pub response_content_types: Vec<String>,
    pub avg_request_bytes: u64,
    pub avg_response_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrafficProfile {
    pub schema_version: u32,
    /// "har" | "openapi"
    pub source: String,
    pub host: Option<String>,
    /// 归一化后的 HTTP 版本集合（如 ["h2", "http/1.1"]）。
    pub http_versions: Vec<String>,
    pub user_agent: Option<String>,
    /// 观测到的 Header 名顺序（小写，按平均位置排序；不含值）。
    pub header_order: Vec<String>,
    /// 安全白名单 Header 的常见取值（Cookie/Authorization 等永不入库）。
    pub default_headers: Vec<(String, String)>,
    pub request_content_types: Vec<String>,
    pub response_content_types: Vec<String>,
    pub request_sizes: Option<SizeDistribution>,
    pub response_sizes: Option<SizeDistribution>,
    /// HAR `entry.time` 分布（毫秒），供抖动区间参考。
    pub timing_ms: Option<SizeDistribution>,
    pub routes: Vec<RouteProfile>,
    pub notes: Vec<String>,
}

impl TrafficProfile {
    pub fn hash(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        crate::policy::sha256_hex(&crate::policy::normalize::canonical_json(&value))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficProfileView {
    pub shell_id: String,
    pub source: String,
    pub imported_at: String,
    pub profile_hash: String,
    pub profile: TrafficProfile,
}

#[derive(Debug, Clone)]
pub struct StoredTrafficProfile {
    pub shell_id: String,
    pub profile: TrafficProfile,
    pub profile_hash: String,
    pub imported_at: String,
}

impl StoredTrafficProfile {
    pub fn view(&self) -> TrafficProfileView {
        TrafficProfileView {
            shell_id: self.shell_id.clone(),
            source: self.profile.source.clone(),
            imported_at: self.imported_at.clone(),
            profile_hash: self.profile_hash.clone(),
            profile: self.profile.clone(),
        }
    }
}

pub(crate) fn sorted_unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let set: BTreeSet<String> = values.into_iter().filter(|item| !item.is_empty()).collect();
    set.into_iter().collect()
}

fn ensure_shell_exists(state: &AppState, shell_id: &str) -> Result<(), String> {
    if shell_id.trim().is_empty() {
        return Err("shellId 不能为空".to_string());
    }
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    let exists = database
        .shell(shell_id)
        .map_err(|error| error.to_string())?
        .is_some();
    if !exists {
        return Err(format!("Shell 不存在：{shell_id}"));
    }
    Ok(())
}

fn store_profile(
    state: &AppState,
    shell_id: &str,
    profile: TrafficProfile,
) -> Result<StoredTrafficProfile, String> {
    let profile_hash = profile.hash();
    let imported_at = chrono::Utc::now().to_rfc3339();
    let stored = StoredTrafficProfile {
        shell_id: shell_id.to_string(),
        profile,
        profile_hash,
        imported_at,
    };
    {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .upsert_traffic_profile(&stored)
            .map_err(|error| error.to_string())?;
    }
    Ok(stored)
}

pub fn import_har(
    state: &AppState,
    shell_id: &str,
    content: &str,
) -> Result<StoredTrafficProfile, String> {
    ensure_shell_exists(state, shell_id)?;
    let profile = har::parse_har(content)?;
    store_profile(state, shell_id, profile)
}

pub fn import_openapi(
    state: &AppState,
    shell_id: &str,
    content: &str,
) -> Result<StoredTrafficProfile, String> {
    ensure_shell_exists(state, shell_id)?;
    let profile = openapi::parse_openapi(content)?;
    store_profile(state, shell_id, profile)
}

pub fn get_profile(
    state: &AppState,
    shell_id: &str,
) -> Result<Option<StoredTrafficProfile>, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .traffic_profile(shell_id)
        .map_err(|error| error.to_string())
}

pub fn list_profiles(state: &AppState) -> Result<Vec<StoredTrafficProfile>, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .list_traffic_profiles()
        .map_err(|error| error.to_string())
}

pub fn remove_profile(state: &AppState, shell_id: &str) -> Result<(), String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .delete_traffic_profile(shell_id)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dosword_sdk::domain::{CreateShell, CreateWorkspace};

    fn state_with_shell() -> (AppState, String) {
        let state = crate::test_app_state();
        let workspace_id = state
            .database
            .lock()
            .unwrap()
            .create_workspace(CreateWorkspace {
                name: "lab".into(),
                authorization_scope: "127.0.0.1".into(),
                expires_at: None,
            })
            .unwrap()
            .id;
        let shell = state
            .database
            .lock()
            .unwrap()
            .create_shell(
                CreateShell {
                    workspace_id,
                    name: "t".into(),
                    endpoint: "http://127.0.0.1/x.php".into(),
                    runtime: "php".into(),
                    protocol_id: crate::protocol::MOCK_PROTOCOL_ID.into(),
                    password: Some("secret".into()),
                    protocol_params: None,
                    confirm_network: false,
                    tags: None,
                },
                crate::protocol::MOCK_PROTOCOL_ID,
            )
            .unwrap();
        (state, shell.id)
    }

    #[test]
    fn profile_store_round_trip_and_remove() {
        let (state, shell_id) = state_with_shell();
        let profile = TrafficProfile {
            schema_version: PROFILE_SCHEMA_VERSION,
            source: "har".into(),
            host: Some("example.com".into()),
            http_versions: vec!["h2".into()],
            user_agent: None,
            header_order: vec!["user-agent".into()],
            default_headers: vec![],
            request_content_types: vec![],
            response_content_types: vec![],
            request_sizes: None,
            response_sizes: None,
            timing_ms: None,
            routes: vec![RouteProfile {
                method: "GET".into(),
                path: "/api/x".into(),
                weight: 1,
                request_content_types: vec![],
                response_content_types: vec![],
                avg_request_bytes: 0,
                avg_response_bytes: 0,
            }],
            notes: vec![],
        };
        let stored = store_profile(&state, &shell_id, profile).unwrap();
        let loaded = get_profile(&state, &shell_id).unwrap().unwrap();
        assert_eq!(loaded.profile_hash, stored.profile_hash);
        assert_eq!(loaded.profile.routes[0].path, "/api/x");
        assert_eq!(list_profiles(&state).unwrap().len(), 1);
        remove_profile(&state, &shell_id).unwrap();
        assert!(get_profile(&state, &shell_id).unwrap().is_none());
    }

    #[test]
    fn importing_unknown_shell_is_rejected() {
        let state = crate::test_app_state();
        let error = import_har(&state, "nope", "{}").unwrap_err();
        assert!(error.contains("Shell 不存在"), "{error}");
    }
}
