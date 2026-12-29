//! P3 异步任务票据（Job Tickets）。
//!
//! 耗时原语（如大目录 grep、批量探测）可以先返回 `job_id`，由调用方轮询
//! `job.status`、按需 `job.cancel`。状态持久化在 `op_jobs` 表；取消旗标放在
//! 进程内 [`JobRegistry`]（进程重启后遗留的 queued/running 记录由启动对账标为
//! `interrupted`）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::ops::envelope::{ErrorCode, OpEnvelope};

#[derive(Default)]
pub struct JobRegistry {
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl JobRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 为任务登记取消旗标。
    pub fn register(&self, job_id: &str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.cancels.lock() {
            guard.insert(job_id.to_string(), Arc::clone(&flag));
        }
        flag
    }

    pub fn flag(&self, job_id: &str) -> Option<Arc<AtomicBool>> {
        self.cancels
            .lock()
            .ok()
            .and_then(|guard| guard.get(job_id).cloned())
    }

    pub fn remove(&self, job_id: &str) {
        if let Ok(mut guard) = self.cancels.lock() {
            guard.remove(job_id);
        }
    }
}

/// 任务记录（`job.status` 的返回体）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpJob {
    pub id: String,
    pub op: String,
    pub params_digest: String,
    /// queued / running / succeeded / failed / cancelled / interrupted
    pub status: String,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

/// 创建任务（queued）。
pub fn create_job(state: &AppState, op: &str, params_digest: &str) -> Result<OpJob, String> {
    let id = format!("job_{}", uuid::Uuid::new_v4().simple());
    let created_at = chrono::Utc::now().to_rfc3339();
    {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .insert_op_job(&id, op, params_digest, "queued", &created_at)
            .map_err(|error| error.to_string())?;
    }
    Ok(OpJob {
        id,
        op: op.to_string(),
        params_digest: params_digest.to_string(),
        status: "queued".to_string(),
        created_at,
        started_at: None,
        finished_at: None,
        result: None,
        error: None,
    })
}

pub fn mark_running(state: &AppState, job_id: &str) -> Result<(), String> {
    let now = chrono::Utc::now().to_rfc3339();
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .start_op_job(job_id, &now)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// 任务收尾：按信封状态落库（succeeded / failed / cancelled）。
pub fn finish(state: &AppState, job_id: &str, envelope: &OpEnvelope) -> Result<(), String> {
    let status = if envelope.status == "ok" {
        "succeeded"
    } else if envelope.error_code == Some(ErrorCode::Cancelled) {
        "cancelled"
    } else {
        "failed"
    };
    let result_json = serde_json::to_string(envelope).ok();
    let error = if status == "failed" {
        envelope
            .data
            .get("message")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    } else {
        None
    };
    let now = chrono::Utc::now().to_rfc3339();
    {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .finish_op_job(
                job_id,
                status,
                &now,
                result_json.as_deref(),
                error.as_deref(),
            )
            .map_err(|error| error.to_string())?;
    }
    state.jobs.remove(job_id);
    Ok(())
}

pub fn get_job(state: &AppState, job_id: &str) -> Result<Option<OpJob>, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .get_op_job(job_id)
        .map_err(|error| error.to_string())
}

/// 最近任务列表（按创建时间倒序，最多 200 条）。
pub fn list_jobs(state: &AppState, limit: u32) -> Result<Vec<OpJob>, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .list_op_jobs(limit)
        .map_err(|error| error.to_string())
}

/// 请求取消：置位进程内取消旗标；返回 (任务记录, 是否仍在运行)。
pub fn request_cancel(state: &AppState, job_id: &str) -> Result<Option<(OpJob, bool)>, String> {
    let Some(job) = get_job(state, job_id)? else {
        return Ok(None);
    };
    let active = matches!(job.status.as_str(), "queued" | "running");
    if active && let Some(flag) = state.jobs.flag(job_id) {
        flag.store(true, Ordering::SeqCst);
    }
    Ok(Some((job, active)))
}

/// 启动对账：上次进程中断遗留的 queued / running 记录标为 interrupted。
pub fn reconcile_interrupted(state: &AppState) -> Result<usize, String> {
    let now = chrono::Utc::now().to_rfc3339();
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .reconcile_op_jobs(&now)
        .map_err(|error| error.to_string())
}
