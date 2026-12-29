//! P3 强类型原语信封与错误码（对应 docs/6）。
//!
//! 所有 `ops::invoke` 的返回都统一为 [`OpEnvelope`]：
//! - `status` / `error_code` / `execution_mode` / `risk_tier` / `trust_level`
//! - `data` + `meta`（`truncated` / `next_cursor` / `spill_artifact_id` /
//!   `total_estimated` / `scanned_files` / `scanned_bytes` / `budget_exhausted` / `job_id`）
//!
//! 有意不把 `Err(String)` 抛给调用方——错误也走同构信封，便于 Agent 与前端
//! 按错误码做确定性分支，而不是解析自由文本。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::RiskTier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// 被 RASP / disable_functions 等目标侧防御拦截（画像驱动硬锁）。
    RaspBlocked,
    PermissionDenied,
    ResourceBudgetExceeded,
    RateLimited,
    InstanceLost,
    ClusterNodeMismatch,
    NotFound,
    InvalidParams,
    NotSupported,
    PolicyDenied,
    HumanApprovalRequired,
    Cancelled,
    Timeout,
    ProtocolError,
    InternalError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// 直接调用目标语言原生 API 或协议原生原语。
    NativeApi,
    /// 在控制面做过滤/切片后只回传命中摘要（服务端下推留待 stub 扩展）。
    ClientPushdown,
    /// 返回异步任务票据（job_id）。
    AsyncTicket,
    /// 纯本地操作（工件检索 / 任务状态查询），零目标流量。
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    LocalTrusted,
    DeterministicParsed,
    /// 来自被控端的数据：不可信输入，进入 AI 上下文前必须做污点隔离。
    UntrustedTargetData,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpMeta {
    pub truncated: bool,
    pub next_cursor: Option<String>,
    pub spill_artifact_id: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    pub total_estimated: Option<u64>,
    pub scanned_files: Option<u64>,
    pub scanned_bytes: Option<u64>,
    #[serde(default)]
    pub budget_exhausted: bool,
    pub job_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpEnvelope {
    /// "ok" | "error"
    pub status: String,
    pub error_code: Option<ErrorCode>,
    pub execution_mode: ExecutionMode,
    pub risk_tier: RiskTier,
    pub trust_level: TrustLevel,
    pub data: Value,
    pub meta: OpMeta,
}

impl OpEnvelope {
    pub fn ok(
        data: Value,
        execution_mode: ExecutionMode,
        risk_tier: RiskTier,
        trust_level: TrustLevel,
        meta: OpMeta,
    ) -> Self {
        Self {
            status: "ok".to_string(),
            error_code: None,
            execution_mode,
            risk_tier,
            trust_level,
            data,
            meta,
        }
    }

    pub fn error(code: ErrorCode, message: impl Into<String>, risk_tier: RiskTier) -> Self {
        Self {
            status: "error".to_string(),
            error_code: Some(code),
            execution_mode: ExecutionMode::NativeApi,
            risk_tier,
            trust_level: TrustLevel::LocalTrusted,
            data: serde_json::json!({ "message": message.into() }),
            meta: OpMeta::default(),
        }
    }

    /// 异步任务已入队。
    pub fn async_queued(job_id: &str) -> Self {
        Self {
            status: "ok".to_string(),
            error_code: None,
            execution_mode: ExecutionMode::AsyncTicket,
            risk_tier: RiskTier::L1,
            trust_level: TrustLevel::LocalTrusted,
            data: serde_json::json!({ "jobId": job_id, "status": "queued" }),
            meta: OpMeta {
                job_id: Some(job_id.to_string()),
                ..OpMeta::default()
            },
        }
    }

    pub fn with_meta(mut self, meta: OpMeta) -> Self {
        self.meta = meta;
        self
    }
}

/// 从策略网关的拒绝信封 / 协议错误文本映射到统一错误码。
pub fn classify_error_message(message: &str) -> ErrorCode {
    if let Ok(value) = serde_json::from_str::<Value>(message)
        && let Some(object) = value.as_object()
    {
        let reason = object
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("");
        if reason == "RASP_EXEC_LOCKED" || reason == "FS_WRITE_LOCKED" {
            return ErrorCode::RaspBlocked;
        }
        if reason == "DEFENSE_PROFILE_UNKNOWN"
            || reason == "DEFENSE_PROFILE_EXPIRED"
            || reason == "UNKNOWN_DEFENSE_DETECTED"
            || reason == "NOISE_BUDGET_EXCEEDED"
            || reason == "CIRCUIT_DEGRADED"
            || reason == "T2_HOST_PROBE_REQUIRES_APPROVAL"
            || reason == "SENSITIVE_TRIPWIRE_PATH"
        {
            return ErrorCode::HumanApprovalRequired;
        }
        match object.get("decision").and_then(Value::as_str) {
            Some("DENY") => return ErrorCode::PolicyDenied,
            Some("HITL_REQUIRE") => return ErrorCode::HumanApprovalRequired,
            _ => {}
        }
    }
    if message.contains("\"decision\":\"HITL_REQUIRE\"") {
        return ErrorCode::HumanApprovalRequired;
    }
    if message.contains("不在授权范围") || message.contains("已过期") && message.contains("授权")
    {
        return ErrorCode::PermissionDenied;
    }
    if message.contains("HTTP 状态异常（401") || message.contains("HTTP 状态异常（403") {
        return ErrorCode::PermissionDenied;
    }
    if message.contains("HTTP 状态异常（404") {
        return ErrorCode::NotFound;
    }
    if message.contains("HTTP 状态异常（429") {
        return ErrorCode::RateLimited;
    }
    if message.contains("超时") || message.contains("timed out") {
        return ErrorCode::Timeout;
    }
    if message.contains("不支持") || message.contains("NotSupported") {
        return ErrorCode::NotSupported;
    }
    if message.contains("鉴权失败") {
        return ErrorCode::PermissionDenied;
    }
    ErrorCode::ProtocolError
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_envelopes_map_to_actionable_codes() {
        let deny = r#"{"decision":"DENY","reason_code":"CLOUD_METADATA_BLOCKED"}"#;
        assert_eq!(classify_error_message(deny), ErrorCode::PolicyDenied);
        let hitl = r#"{"decision":"HITL_REQUIRE","reason_code":"DEFENSE_PROFILE_EXPIRED"}"#;
        assert_eq!(
            classify_error_message(hitl),
            ErrorCode::HumanApprovalRequired
        );
        let rasp = r#"{"decision":"DENY","reason_code":"RASP_EXEC_LOCKED"}"#;
        assert_eq!(classify_error_message(rasp), ErrorCode::RaspBlocked);
    }

    #[test]
    fn protocol_messages_map_to_codes() {
        assert_eq!(
            classify_error_message("HTTP 状态异常（403）：forbidden"),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            classify_error_message("当前协议不支持该操作"),
            ErrorCode::NotSupported
        );
    }
}
