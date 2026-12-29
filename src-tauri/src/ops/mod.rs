//! P3 强类型后渗透操作原语层（对应 docs/6）。
//!
//! 统一入口 [`invoke`] / [`invoke_with_cancel`]：所有返回都是 [`OpEnvelope`]，
//! 错误也走结构化错误码；大结果落 [`spill`] 工件库，只回句柄与预览；枚举/读取类
//! 原语统一带 `meta`（`truncated` / `next_cursor` / `total_estimated` /
//! `scanned_*` / `budget_exhausted`）。耗时任务可走 [`jobs`] 票据。
//!
//! P3 覆盖的原语：`fs.list`、`fs.read`、`fs.grep`、`db.query`、`net.probe`、
//! `net.http_req`、`artifact.inspect`、`artifact.grep`、`job.status`、`job.cancel`。
//!
//! 诚实说明：`fs.grep` 的匹配过滤目前在控制面完成（经协议原生 read/list），
//! 只把命中摘要回给调用方（`execution_mode = client_pushdown`）；服务端 stub
//! 内建 grep 需后续协议扩展。`net.probe` 走原生 TCP 连接，不派生进程。

pub mod envelope;
pub mod jobs;
pub mod spill;

pub use envelope::{
    ErrorCode, ExecutionMode, OpEnvelope, OpMeta, TrustLevel, classify_error_message,
};

use std::collections::HashSet;
use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use dosword_sdk::domain::{AppSettings, DbConnection, FileEntry};
use dosword_sdk::{Protocol, SessionState};

use crate::AppState;
use crate::policy::{self, Caller, GateRequest, RiskTier};

/// 控制面响应的默认内联上限（字节/条数），超过即旁路落盘。
const INLINE_READ_MAX: usize = 16 * 1024;
const INLINE_HTTP_MAX: usize = 64 * 1024;
const INLINE_GREP_MATCHES: usize = 25;

// ---------------------------------------------------------------------------
// 请求契约
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpRequest {
    pub op: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// true 时改为异步任务票据（返回 job_id；轮询 `job.status`）。
    #[serde(default)]
    pub async_exec: bool,
}

// ---------------------------------------------------------------------------
// 游标工具
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OffsetCursor {
    v: u8,
    offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrepCursor {
    v: u8,
    start_path: String,
    start_line: usize,
}

fn encode_cursor<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_cursor<T: DeserializeOwned>(cursor: &str) -> Result<T, String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| "游标不是合法 Base64URL".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "游标内容无法解析".to_string())
}

fn decode_offset_cursor(cursor: Option<&str>) -> Result<usize, String> {
    match cursor {
        None => Ok(0),
        Some(raw) => {
            let decoded: OffsetCursor = decode_cursor(raw)?;
            if decoded.v != 1 {
                return Err("不支持的游标版本".to_string());
            }
            Ok(decoded.offset as usize)
        }
    }
}

#[allow(clippy::result_large_err)]
fn parse_params<T: DeserializeOwned>(params: &Value, tier: RiskTier) -> Result<T, OpEnvelope> {
    let value = if params.is_null() {
        json!({})
    } else {
        params.clone()
    };
    serde_json::from_value(value).map_err(|error| {
        OpEnvelope::error(
            ErrorCode::InvalidParams,
            format!("参数不合法：{error}"),
            tier,
        )
    })
}

fn error_from_message(message: String, tier: RiskTier) -> OpEnvelope {
    let code = classify_error_message(&message);
    let mut envelope = OpEnvelope::error(code, message.clone(), tier);
    if let Ok(value) = serde_json::from_str::<Value>(&message)
        && value.is_object()
    {
        envelope.data = value;
    }
    envelope
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

#[allow(clippy::result_large_err)]
fn require_session<'a>(
    state: &'a AppState,
    request: &OpRequest,
    tier: RiskTier,
) -> Result<crate::commands::SessionCtx<'a>, OpEnvelope> {
    let Some(session_id) = request.session_id.as_deref().filter(|id| !id.is_empty()) else {
        return Err(OpEnvelope::error(
            ErrorCode::InvalidParams,
            "缺少 sessionId",
            tier,
        ));
    };
    crate::commands::session_ctx(state, session_id).map_err(|message| {
        let code = if message.contains("会话不存在") || message.contains("会话锁") {
            ErrorCode::InstanceLost
        } else if message.contains("授权") || message.contains("过期") || message.contains("到期")
        {
            ErrorCode::PermissionDenied
        } else {
            ErrorCode::ProtocolError
        };
        OpEnvelope::error(code, message, tier)
    })
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

pub fn invoke(state: &AppState, request: &OpRequest) -> OpEnvelope {
    invoke_with_cancel(state, request, None)
}

/// 带取消旗标的入口（异步任务 worker 与测试用）。
pub fn invoke_with_cancel(
    state: &AppState,
    request: &OpRequest,
    cancel: Option<&AtomicBool>,
) -> OpEnvelope {
    let started = Instant::now();
    let mut envelope = if cancel
        .map(|flag| flag.load(Ordering::SeqCst))
        .unwrap_or(false)
    {
        OpEnvelope::error(ErrorCode::Cancelled, "任务已取消", RiskTier::L1)
    } else {
        match request.op.as_str() {
            "fs.list" => op_fs_list(state, request),
            "fs.read" => op_fs_read(state, request),
            "fs.grep" => op_fs_grep(state, request, cancel, started),
            "db.query" => op_db_query(state, request),
            "net.probe" => op_net_probe(state, request),
            "net.http_req" => op_net_http_req(state, request),
            "artifact.inspect" => op_artifact_inspect(state, request),
            "artifact.grep" => op_artifact_grep(state, request),
            "job.status" => op_job_status(state, request),
            "job.cancel" => op_job_cancel(state, request),
            other => OpEnvelope::error(
                ErrorCode::NotSupported,
                format!("未知原语：{other}"),
                RiskTier::L1,
            ),
        }
    };
    envelope.meta.duration_ms = started.elapsed().as_millis() as u64;
    envelope
}

// ---------------------------------------------------------------------------
// fs.list / fs.read
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsListParams {
    path: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsReadParams {
    path: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    spill: Option<bool>,
}

/// 列表/行集分页切片：返回 (当前页, 下一页 offset)。
fn page_slice<T: Clone>(items: &[T], offset: usize, limit: usize) -> (Vec<T>, Option<usize>) {
    let total = items.len();
    let start = offset.min(total);
    let end = (start + limit).min(total);
    let next = if end < total { Some(end) } else { None };
    (items[start..end].to_vec(), next)
}

fn op_fs_list(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: FsListParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let ctx = match require_session(state, request, tier) {
        Ok(ctx) => ctx,
        Err(envelope) => return envelope,
    };
    let session_id = request.session_id.as_deref().unwrap_or_default();
    let listing = match crate::commands::with_session(state, session_id, |session| {
        ctx.protocol.list_dir(session, &params.path, &ctx.settings)
    }) {
        Ok(listing) => listing,
        Err(message) => return error_from_message(message, tier),
    };
    let offset = match decode_offset_cursor(params.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(message) => return OpEnvelope::error(ErrorCode::InvalidParams, message, tier),
    };
    let limit = params.limit.unwrap_or(100).clamp(1, 500) as usize;
    let total = listing.entries.len() as u64;
    let (entries, next) = page_slice(&listing.entries, offset, limit);
    let next_cursor = next.map(|offset| {
        encode_cursor(&OffsetCursor {
            v: 1,
            offset: offset as u64,
        })
    });
    let meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        total_estimated: Some(total),
        ..OpMeta::default()
    };
    OpEnvelope::ok(
        json!({ "path": params.path, "entries": entries }),
        ExecutionMode::NativeApi,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    )
}

fn op_fs_read(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: FsReadParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let ctx = match require_session(state, request, tier) {
        Ok(ctx) => ctx,
        Err(envelope) => return envelope,
    };
    let session_id = request.session_id.as_deref().unwrap_or_default();
    let offset = params.offset.unwrap_or(0);
    let cap = params.max_bytes.unwrap_or(64 * 1024).clamp(1, 1024 * 1024);
    let requested = params
        .length
        .filter(|value| *value > 0)
        .unwrap_or(cap)
        .min(cap);
    let data = match crate::commands::with_session(state, session_id, |session| {
        ctx.protocol
            .read_chunk(session, &params.path, offset, requested, &ctx.settings)
    }) {
        Ok(data) => data,
        Err(message) => return error_from_message(message, tier),
    };
    let size = data.len() as u64;
    let eof = size < requested;
    let next_cursor = if eof {
        None
    } else {
        Some(encode_cursor(&OffsetCursor {
            v: 1,
            offset: offset + size,
        }))
    };
    let bytes = data;
    let spill_requested = params.spill.unwrap_or(false) || bytes.len() > INLINE_READ_MAX;
    let mut meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        ..OpMeta::default()
    };
    let data = if spill_requested {
        match spill::store_artifact(state, "application/octet-stream", &bytes) {
            Ok(artifact) => {
                meta.spill_artifact_id = Some(artifact.artifact_id.clone());
                meta.truncated = meta.truncated || artifact.truncated;
                json!({
                    "path": params.path,
                    "offset": offset,
                    "size": size,
                    "eof": eof,
                    "artifact": artifact,
                })
            }
            Err(message) => {
                return OpEnvelope::error(
                    ErrorCode::InternalError,
                    format!("旁路工件写入失败：{message}"),
                    tier,
                );
            }
        }
    } else {
        json!({
            "path": params.path,
            "offset": offset,
            "size": size,
            "eof": eof,
            "dataB64": base64::engine::general_purpose::STANDARD.encode(&bytes),
        })
    };
    OpEnvelope::ok(
        data,
        ExecutionMode::NativeApi,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    )
}

// ---------------------------------------------------------------------------
// fs.grep（控制面过滤 + 预算护栏）
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsGrepParams {
    root: String,
    #[serde(default)]
    glob: Option<String>,
    pattern: String,
    #[serde(default)]
    ignore_case: Option<bool>,
    #[serde(default)]
    max_matches: Option<u32>,
    #[serde(default)]
    max_scan_bytes: Option<u64>,
    #[serde(default)]
    max_files: Option<u32>,
    #[serde(default)]
    max_depth: Option<u32>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    spill: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrepMatch {
    pub path: String,
    pub line: usize,
    pub offset: usize,
    pub snippet: String,
}

/// 检索源抽象：生产走协议原生 list/read，测试用内存 fixture。
pub trait GrepSource {
    fn list_dir(&mut self, path: &str) -> Result<Vec<FileEntry>, String>;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String>;
}

struct SessionGrepSource<'a> {
    protocol: &'a dyn Protocol,
    session: &'a dyn SessionState,
    settings: &'a AppSettings,
}

impl GrepSource for SessionGrepSource<'_> {
    fn list_dir(&mut self, path: &str) -> Result<Vec<FileEntry>, String> {
        self.protocol
            .list_dir(self.session, path, self.settings)
            .map(|listing| listing.entries)
            .map_err(|error| error.to_string())
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.protocol
            .read_file(self.session, path, self.settings)
            .map_err(|error| error.to_string())
    }
}

struct GrepLimits {
    max_matches: usize,
    max_scan_bytes: u64,
    max_files: usize,
    max_depth: u32,
    timeout: Duration,
    glob: Option<Regex>,
    pattern: Regex,
}

#[derive(Debug, Default)]
struct GrepOutcome {
    matches: Vec<GrepMatch>,
    next_cursor: Option<String>,
    truncated: bool,
    budget_exhausted: bool,
    cancelled: bool,
    scanned_files: u64,
    scanned_bytes: u64,
    skipped_files: u64,
    total_candidates: u64,
}

fn compile_glob(glob: Option<&str>) -> Result<Option<Regex>, String> {
    let Some(glob) = glob.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if glob == "*" {
        return Ok(None);
    }
    let mut pattern = String::from("^");
    let mut in_brace = false;
    for ch in glob.chars() {
        match (ch, in_brace) {
            ('*', _) => pattern.push_str("[^/]*"),
            ('?', _) => pattern.push_str("[^/]"),
            ('{', _) => {
                pattern.push_str("(?:");
                in_brace = true;
            }
            ('}', _) => {
                pattern.push(')');
                in_brace = false;
            }
            (',', true) => pattern.push('|'),
            (other, _) => pattern.push_str(&regex::escape(&other.to_string())),
        }
    }
    if in_brace {
        return Err("glob 大括号未闭合".to_string());
    }
    pattern.push('$');
    Regex::new(&pattern)
        .map(Some)
        .map_err(|error| format!("glob 编译失败：{error}"))
}

fn cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel
        .map(|flag| flag.load(Ordering::SeqCst))
        .unwrap_or(false)
}

#[allow(clippy::too_many_lines)]
fn run_grep(
    source: &mut dyn GrepSource,
    limits: &GrepLimits,
    root: &str,
    cursor: Option<(String, usize)>,
    cancel: Option<&AtomicBool>,
    started: Instant,
) -> GrepOutcome {
    let mut outcome = GrepOutcome::default();
    let mut candidates: Vec<FileEntry> = Vec::new();
    let mut dirs: Vec<(String, u32)> = vec![(root.to_string(), 0)];
    let mut visited: HashSet<String> = HashSet::new();
    let mut dirs_visited = 0usize;
    let mut discovery_truncated = false;
    const MAX_DIRS: usize = 400;
    const MAX_CANDIDATES: usize = 2000;

    while let Some((dir, depth)) = dirs.pop() {
        if dirs_visited >= MAX_DIRS {
            discovery_truncated = true;
            break;
        }
        dirs_visited += 1;
        let entries = match source.list_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries {
            if entry.is_dir {
                if depth < limits.max_depth && visited.insert(entry.path.clone()) {
                    dirs.push((entry.path, depth + 1));
                }
            } else if limits
                .glob
                .as_ref()
                .map(|regex| regex.is_match(&entry.name))
                .unwrap_or(true)
            {
                candidates.push(entry);
                if candidates.len() >= MAX_CANDIDATES {
                    discovery_truncated = true;
                    break;
                }
            }
        }
        if discovery_truncated {
            break;
        }
    }
    candidates.sort_by(|left, right| left.path.cmp(&right.path));
    outcome.total_candidates = candidates.len() as u64;

    let mut start_idx = 0usize;
    let mut start_path = String::new();
    let mut start_line = 1usize;
    if let Some((path, line)) = cursor {
        start_idx = candidates.partition_point(|entry| entry.path < path);
        if candidates
            .get(start_idx)
            .map(|entry| entry.path == path)
            .unwrap_or(false)
        {
            start_path = path;
            start_line = line.max(1);
        }
    }

    'outer: for idx in start_idx..candidates.len() {
        let entry = &candidates[idx];
        let line_start = if entry.path == start_path {
            start_line
        } else {
            1
        };
        if cancelled(cancel) {
            outcome.cancelled = true;
            break;
        }
        if started.elapsed() >= limits.timeout {
            outcome.budget_exhausted = true;
            outcome.truncated = true;
            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                v: 1,
                start_path: entry.path.clone(),
                start_line: line_start,
            }));
            break;
        }
        if outcome.scanned_files as usize >= limits.max_files {
            outcome.budget_exhausted = true;
            outcome.truncated = true;
            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                v: 1,
                start_path: entry.path.clone(),
                start_line: line_start,
            }));
            break;
        }
        if outcome.scanned_bytes >= limits.max_scan_bytes {
            outcome.budget_exhausted = true;
            outcome.truncated = true;
            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                v: 1,
                start_path: entry.path.clone(),
                start_line: line_start,
            }));
            break;
        }
        let bytes = match source.read_file(&entry.path) {
            Ok(bytes) => bytes,
            Err(_) => {
                outcome.skipped_files += 1;
                continue;
            }
        };
        let remaining = limits.max_scan_bytes - outcome.scanned_bytes;
        let budget_cut = bytes.len() as u64 > remaining;
        let effective = &bytes[..bytes.len().min(remaining as usize)];
        outcome.scanned_bytes += effective.len() as u64;
        outcome.scanned_files += 1;
        let text = String::from_utf8_lossy(effective);
        let total_lines = text.lines().count();
        let mut byte_offset = 0usize;
        let mut resume_line: Option<usize> = None;
        'lines: for (index, raw_line) in text.split_inclusive('\n').enumerate() {
            let line_no = index + 1;
            let line_len = raw_line.len();
            let line_content = raw_line.trim_end_matches(['\n', '\r']);
            if line_no >= line_start {
                if cancelled(cancel) {
                    outcome.cancelled = true;
                    break 'outer;
                }
                if started.elapsed() >= limits.timeout {
                    outcome.budget_exhausted = true;
                    outcome.truncated = true;
                    resume_line = Some(line_no);
                    break 'lines;
                }
                if limits.pattern.is_match(line_content) {
                    outcome.matches.push(GrepMatch {
                        path: entry.path.clone(),
                        line: line_no,
                        offset: byte_offset,
                        snippet: truncate_chars(line_content.trim(), 200),
                    });
                    if outcome.matches.len() >= limits.max_matches {
                        let has_more_in_file = line_no < total_lines;
                        if has_more_in_file {
                            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                                v: 1,
                                start_path: entry.path.clone(),
                                start_line: line_no + 1,
                            }));
                            outcome.truncated = true;
                        } else if let Some(next_entry) = candidates.get(idx + 1) {
                            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                                v: 1,
                                start_path: next_entry.path.clone(),
                                start_line: 1,
                            }));
                            outcome.truncated = true;
                        }
                        break 'outer;
                    }
                }
            }
            byte_offset += line_len;
        }
        if let Some(line_no) = resume_line {
            if line_no <= total_lines {
                outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                    v: 1,
                    start_path: entry.path.clone(),
                    start_line: line_no,
                }));
            }
            break 'outer;
        }
        if budget_cut {
            // 预算在行中间截断时，这一行已扫描了前缀；游标推进到下一行，避免同游标死循环。
            let next_line = total_lines + 1;
            outcome.budget_exhausted = true;
            outcome.truncated = true;
            outcome.next_cursor = Some(encode_cursor(&GrepCursor {
                v: 1,
                start_path: entry.path.clone(),
                start_line: next_line,
            }));
            break 'outer;
        }
    }
    if discovery_truncated {
        outcome.budget_exhausted = true;
        outcome.truncated = true;
    }
    if outcome.cancelled {
        outcome.next_cursor = None;
        outcome.truncated = true;
    }
    outcome
}

fn grep_envelope(state: &AppState, outcome: GrepOutcome, spill_requested: bool) -> OpEnvelope {
    let tier = RiskTier::L1;
    if outcome.cancelled {
        let mut envelope = OpEnvelope::error(ErrorCode::Cancelled, "检索任务已取消", tier);
        envelope.meta.scanned_files = Some(outcome.scanned_files);
        envelope.meta.scanned_bytes = Some(outcome.scanned_bytes);
        return envelope;
    }
    let mut meta = OpMeta {
        truncated: outcome.truncated || outcome.next_cursor.is_some(),
        next_cursor: outcome.next_cursor.clone(),
        total_estimated: Some(outcome.total_candidates),
        scanned_files: Some(outcome.scanned_files),
        scanned_bytes: Some(outcome.scanned_bytes),
        budget_exhausted: outcome.budget_exhausted,
        ..OpMeta::default()
    };
    let inline = outcome.matches.len() <= INLINE_GREP_MATCHES && !spill_requested;
    if inline {
        return OpEnvelope::ok(
            json!({
                "matches": outcome.matches,
                "matchCount": outcome.matches.len(),
                "skippedFiles": outcome.skipped_files,
            }),
            ExecutionMode::ClientPushdown,
            tier,
            TrustLevel::UntrustedTargetData,
            meta,
        );
    }
    let bytes = serde_json::to_vec_pretty(&outcome.matches).unwrap_or_default();
    match spill::store_artifact(state, "application/json", &bytes) {
        Ok(artifact) => {
            meta.spill_artifact_id = Some(artifact.artifact_id.clone());
            meta.truncated = meta.truncated || artifact.truncated;
            let preview: Vec<GrepMatch> = outcome.matches.iter().take(5).cloned().collect();
            OpEnvelope::ok(
                json!({
                    "matchCount": outcome.matches.len(),
                    "matchesPreview": preview,
                    "artifact": artifact,
                    "skippedFiles": outcome.skipped_files,
                }),
                ExecutionMode::ClientPushdown,
                tier,
                TrustLevel::UntrustedTargetData,
                meta,
            )
        }
        Err(message) => OpEnvelope::error(
            ErrorCode::InternalError,
            format!("旁路工件写入失败：{message}"),
            tier,
        ),
    }
}

fn op_fs_grep(
    state: &AppState,
    request: &OpRequest,
    cancel: Option<&AtomicBool>,
    started: Instant,
) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: FsGrepParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let pattern = match regex::RegexBuilder::new(&params.pattern)
        .case_insensitive(params.ignore_case.unwrap_or(false))
        .build()
    {
        Ok(pattern) => pattern,
        Err(error) => {
            return OpEnvelope::error(
                ErrorCode::InvalidParams,
                format!("正则不合法：{error}"),
                tier,
            );
        }
    };
    let glob = match compile_glob(params.glob.as_deref()) {
        Ok(glob) => glob,
        Err(message) => return OpEnvelope::error(ErrorCode::InvalidParams, message, tier),
    };
    let cursor = match params.cursor.as_deref() {
        None => None,
        Some(raw) => match decode_cursor::<GrepCursor>(raw) {
            Ok(decoded) if decoded.v == 1 => Some((decoded.start_path, decoded.start_line)),
            _ => return OpEnvelope::error(ErrorCode::InvalidParams, "无效的检索游标", tier),
        },
    };
    let limits = GrepLimits {
        max_matches: params.max_matches.unwrap_or(50).clamp(1, 500) as usize,
        max_scan_bytes: params
            .max_scan_bytes
            .unwrap_or(8 * 1024 * 1024)
            .clamp(1, 64 * 1024 * 1024),
        max_files: params.max_files.unwrap_or(200).clamp(1, 2000) as usize,
        max_depth: params.max_depth.unwrap_or(4).min(12),
        timeout: Duration::from_millis(params.timeout_ms.unwrap_or(5000).clamp(50, 30_000)),
        glob,
        pattern,
    };
    let ctx = match require_session(state, request, tier) {
        Ok(ctx) => ctx,
        Err(envelope) => return envelope,
    };
    let session_id = request.session_id.as_deref().unwrap_or_default();
    let outcome = match crate::commands::with_session(state, session_id, |session| {
        let mut source = SessionGrepSource {
            protocol: ctx.protocol,
            session,
            settings: &ctx.settings,
        };
        Ok(run_grep(
            &mut source,
            &limits,
            &params.root,
            cursor.clone(),
            cancel,
            started,
        ))
    }) {
        Ok(outcome) => outcome,
        Err(message) => return error_from_message(message, tier),
    };
    grep_envelope(state, outcome, params.spill.unwrap_or(false))
}

// ---------------------------------------------------------------------------
// db.query
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DbQueryParams {
    connection: DbConnection,
    sql: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

fn op_db_query(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L2;
    let params: DbQueryParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let ctx = match require_session(state, request, tier) {
        Ok(ctx) => ctx,
        Err(envelope) => return envelope,
    };
    let session_id = request.session_id.as_deref().unwrap_or_default();
    let offset = match decode_offset_cursor(params.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(message) => return OpEnvelope::error(ErrorCode::InvalidParams, message, tier),
    };
    let gate = GateRequest::new(
        "db.query",
        Caller::Human,
        json!({
            "driver": params.connection.driver,
            "host": params.connection.host,
            "sql": params.sql,
        }),
    )
    .session(&ctx.shell.id, &ctx.workspace_id, &ctx.shell.endpoint);
    let result = match policy::run(state, gate, || {
        let mut connection_value = serde_json::to_value(&params.connection)
            .map_err(|error| format!("连接参数序列化失败：{error}"))?;
        crate::kg::resolve_placeholders(state, &mut connection_value)?;
        let connection: dosword_sdk::domain::DbConnection =
            serde_json::from_value(connection_value)
                .map_err(|error| format!("连接参数解析失败：{error}"))?;
        crate::commands::with_session(state, session_id, |session| {
            ctx.protocol
                .db_query(session, &connection, &params.sql, &ctx.settings)
        })
    }) {
        Ok(result) => result,
        Err(message) => return error_from_message(message, tier),
    };
    let limit = params.limit.unwrap_or(50).clamp(1, 500) as usize;
    let total = result.rows.len() as u64;
    let (rows, next) = page_slice(&result.rows, offset, limit);
    let next_cursor = next.map(|offset| {
        encode_cursor(&OffsetCursor {
            v: 1,
            offset: offset as u64,
        })
    });
    let meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        total_estimated: Some(total),
        ..OpMeta::default()
    };
    OpEnvelope::ok(
        json!({
            "columns": result.columns,
            "rows": rows,
            "rowCount": rows.len(),
            "affected": result.affected,
            "durationMs": result.duration_ms,
        }),
        ExecutionMode::NativeApi,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    )
}

// ---------------------------------------------------------------------------
// net.probe / net.http_req
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeTarget {
    host: String,
    port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetProbeParams {
    targets: Vec<ProbeTarget>,
    #[serde(default)]
    concurrency: Option<u32>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    allow_unscoped: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeResultItem {
    host: String,
    port: u16,
    open: bool,
    latency_ms: u64,
    banner: Option<String>,
    error: Option<String>,
}

fn endpoint_for_scope(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("tcp://[{host}]:{port}")
    } else {
        format!("tcp://{host}:{port}")
    }
}

/// 逐个目标授权检查（没有绑定 Shell 的网络原语走联合 Workspace 范围）。
fn authorize_targets(
    state: &AppState,
    endpoints: &[String],
    allow_unscoped: bool,
    audit_action: &str,
) -> Result<(), String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    let mut overrides = Vec::new();
    for endpoint in endpoints {
        match crate::auth::require_in_any_scope(&database, endpoint) {
            Ok(_) => {}
            Err(error) if allow_unscoped => overrides.push(format!("{endpoint}（{error}）")),
            Err(error) => return Err(format!("{error}（如需显式覆盖请设置 allowUnscoped）")),
        }
    }
    if !overrides.is_empty() {
        let _ = database.record_audit(
            None,
            None,
            audit_action,
            "override",
            &format!("显式覆盖授权范围：{}", overrides.join("；")),
        );
    }
    Ok(())
}

fn require_http_enabled(state: &AppState) -> Result<AppSettings, String> {
    let settings = crate::commands::current_settings(state)?;
    if !settings.http_enabled {
        return Err("真实网络协议尚未在「设置」中开启授权声明".to_string());
    }
    Ok(settings)
}

fn probe_one(host: &str, port: u16, timeout: Duration) -> ProbeResultItem {
    let started = Instant::now();
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(error) => {
            return ProbeResultItem {
                host: host.to_string(),
                port,
                open: false,
                latency_ms: started.elapsed().as_millis() as u64,
                banner: None,
                error: Some(format!("解析失败：{error}")),
            };
        }
    };
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(mut stream) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let _ = stream.set_read_timeout(Some(Duration::from_millis(120)));
                let mut buffer = [0u8; 256];
                let banner = match stream.read(&mut buffer) {
                    Ok(count) if count > 0 => {
                        let text = String::from_utf8_lossy(&buffer[..count]).into_owned();
                        let clean: String = text
                            .chars()
                            .map(|ch| if ch.is_control() { ' ' } else { ch })
                            .collect();
                        Some(truncate_chars(clean.trim(), 200))
                    }
                    _ => None,
                };
                return ProbeResultItem {
                    host: host.to_string(),
                    port,
                    open: true,
                    latency_ms,
                    banner,
                    error: None,
                };
            }
            Err(_) => continue,
        }
    }
    ProbeResultItem {
        host: host.to_string(),
        port,
        open: false,
        latency_ms: started.elapsed().as_millis() as u64,
        banner: None,
        error: Some("连接失败或超时".to_string()),
    }
}

fn op_net_probe(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L2;
    let params: NetProbeParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    if params.targets.is_empty() {
        return OpEnvelope::error(ErrorCode::InvalidParams, "targets 不能为空", tier);
    }
    if params.targets.len() > 1024 {
        return OpEnvelope::error(
            ErrorCode::InvalidParams,
            "targets 最多 1024 个（分页用 cursor/limit）",
            tier,
        );
    }
    let offset = match decode_offset_cursor(params.cursor.as_deref()) {
        Ok(offset) => offset,
        Err(message) => return OpEnvelope::error(ErrorCode::InvalidParams, message, tier),
    };
    let limit = params.limit.unwrap_or(16).clamp(1, 64) as usize;
    if offset >= params.targets.len() {
        return OpEnvelope::error(ErrorCode::InvalidParams, "cursor 超出 targets 范围", tier);
    }
    let end = (offset + limit).min(params.targets.len());
    let page: Vec<ProbeTarget> = params.targets[offset..end].to_vec();
    if let Err(message) = require_http_enabled(state) {
        return OpEnvelope::error(ErrorCode::PermissionDenied, message, tier);
    }
    let endpoints: Vec<String> = page
        .iter()
        .map(|target| endpoint_for_scope(&target.host, target.port))
        .collect();
    if let Err(message) = authorize_targets(
        state,
        &endpoints,
        params.allow_unscoped.unwrap_or(false),
        "ops.net_probe",
    ) {
        return OpEnvelope::error(ErrorCode::PermissionDenied, message, tier);
    }
    let gate_params = json!({
        "targets": page.iter().map(|target| json!({"host": target.host, "port": target.port})).collect::<Vec<_>>(),
    });
    let gate = GateRequest::new("net.probe", Caller::Human, gate_params).target(
        &page
            .first()
            .map(|target| target.host.clone())
            .unwrap_or_default(),
    );
    let pass = match policy::begin(state, gate) {
        Ok(pass) => pass,
        Err(message) => return error_from_message(message, tier),
    };
    let timeout = Duration::from_millis(params.timeout_ms.unwrap_or(500).clamp(50, 5000));
    let count = page.len();
    let results: Mutex<Vec<Option<ProbeResultItem>>> = Mutex::new(vec![None; count]);
    let next = AtomicUsize::new(0);
    let workers = (params.concurrency.unwrap_or(8).clamp(1, 32) as usize).min(count);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= count {
                        break;
                    }
                    let target = &page[index];
                    let item = probe_one(&target.host, target.port, timeout);
                    if let Ok(mut guard) = results.lock() {
                        guard[index] = Some(item);
                    }
                }
            });
        }
    });
    let items: Vec<ProbeResultItem> = results
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect();
    let next_cursor = if end < params.targets.len() {
        Some(encode_cursor(&OffsetCursor {
            v: 1,
            offset: end as u64,
        }))
    } else {
        None
    };
    let meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        total_estimated: Some(params.targets.len() as u64),
        ..OpMeta::default()
    };
    let envelope = OpEnvelope::ok(
        json!({ "results": items }),
        ExecutionMode::NativeApi,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    );
    pass.commit(state);
    envelope
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetHttpParams {
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    allow_unscoped: Option<bool>,
    #[serde(default)]
    spill: Option<bool>,
}

fn op_net_http_req(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L2;
    let params: NetHttpParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let url = match url::Url::parse(&params.url) {
        Ok(url) => url,
        Err(_) => {
            return OpEnvelope::error(ErrorCode::InvalidParams, "URL 不合法", tier);
        }
    };
    let settings = match require_http_enabled(state) {
        Ok(settings) => settings,
        Err(message) => return OpEnvelope::error(ErrorCode::PermissionDenied, message, tier),
    };
    if let Err(message) = authorize_targets(
        state,
        std::slice::from_ref(&params.url),
        params.allow_unscoped.unwrap_or(false),
        "ops.net_http_req",
    ) {
        return OpEnvelope::error(ErrorCode::PermissionDenied, message, tier);
    }
    let method = params.method.unwrap_or_else(|| "GET".to_string());
    let headers = params.headers.unwrap_or_default();
    let body = params.body.unwrap_or_default();
    let gate = GateRequest::new(
        "net.http_req",
        Caller::Human,
        json!({
            "method": method,
            "url": params.url,
            "headers": headers.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(),
            "bodyLen": body.len(),
            "bodySha256": crate::policy::sha256_hex(&body),
        }),
    )
    .target(url.host_str().unwrap_or(""));
    let pass = match policy::begin(state, gate) {
        Ok(pass) => pass,
        Err(message) => return error_from_message(message, tier),
    };
    let envelope = (|| -> OpEnvelope {
        // 策略已放行：在真正发包前还原凭据占位符。占位符形式进入策略摘要与账本，
        // 真实凭据只留在本次请求内，不落盘。
        let mut parts = json!({
            "url": params.url,
            "headers": headers,
            "body": body,
        });
        if let Err(message) = crate::kg::resolve_placeholders(state, &mut parts) {
            return OpEnvelope::error(
                ErrorCode::PermissionDenied,
                format!("凭据占位符解析失败：{message}"),
                tier,
            );
        }
        let request_url = parts["url"].as_str().unwrap_or_default().to_string();
        let resolved_headers: Vec<(String, String)> =
            match serde_json::from_value(parts["headers"].clone()) {
                Ok(headers) => headers,
                Err(error) => {
                    return OpEnvelope::error(
                        ErrorCode::InvalidParams,
                        format!("请求头解析失败：{error}"),
                        tier,
                    );
                }
            };
        let request_body = parts["body"].as_str().unwrap_or_default().to_string();
        let client = crate::protocol::transport::build_client(&settings);
        let request_method = match reqwest::Method::from_bytes(method.as_bytes()) {
            Ok(method) => method,
            Err(_) => {
                return OpEnvelope::error(
                    ErrorCode::InvalidParams,
                    format!("不支持的请求方法：{method}"),
                    tier,
                );
            }
        };
        let mut builder = client.request(request_method, &request_url);
        for (name, value) in &resolved_headers {
            if !name.trim().is_empty() {
                builder = builder.header(name.trim(), value);
            }
        }
        if !request_body.is_empty()
            && !resolved_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
        {
            builder = builder.header("Content-Type", "application/x-www-form-urlencoded");
        }
        let response = match builder.body(request_body).send() {
            Ok(response) => response,
            Err(error) => {
                return OpEnvelope::error(
                    ErrorCode::ProtocolError,
                    format!("请求失败：{error}"),
                    tier,
                );
            }
        };
        let status = response.status();
        let status_text = status.canonical_reason().unwrap_or("").to_string();
        let response_headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or("?").to_string(),
                )
            })
            .collect();
        let bytes = match response.bytes() {
            Ok(bytes) => bytes,
            Err(error) => {
                return OpEnvelope::error(
                    ErrorCode::ProtocolError,
                    format!("读取响应失败：{error}"),
                    tier,
                );
            }
        };
        let max_bytes = settings.max_file_size_mb.saturating_mul(1024 * 1024) as usize;
        if bytes.len() > max_bytes {
            return OpEnvelope::error(
                ErrorCode::ResourceBudgetExceeded,
                format!("响应超过大小上限（{} MB）", settings.max_file_size_mb),
                tier,
            );
        }
        let mut meta = OpMeta::default();
        let spill_requested = params.spill.unwrap_or(false) || bytes.len() > INLINE_HTTP_MAX;
        let data = if spill_requested {
            match spill::store_artifact(state, "text/plain; charset=utf-8", &bytes) {
                Ok(artifact) => {
                    meta.spill_artifact_id = Some(artifact.artifact_id.clone());
                    meta.truncated = artifact.truncated;
                    json!({
                        "status": status.as_u16(),
                        "statusText": status_text,
                        "headers": response_headers,
                        "byteLength": bytes.len(),
                        "artifact": artifact,
                    })
                }
                Err(message) => {
                    return OpEnvelope::error(
                        ErrorCode::InternalError,
                        format!("旁路工件写入失败：{message}"),
                        tier,
                    );
                }
            }
        } else {
            json!({
                "status": status.as_u16(),
                "statusText": status_text,
                "headers": response_headers,
                "byteLength": bytes.len(),
                "body": String::from_utf8_lossy(&bytes).into_owned(),
            })
        };
        OpEnvelope::ok(
            data,
            ExecutionMode::NativeApi,
            tier,
            TrustLevel::UntrustedTargetData,
            meta,
        )
    })();
    if envelope.status == "ok" {
        pass.commit(state);
    } else {
        pass.fail(state, "net.http_req 失败");
    }
    envelope
}

// ---------------------------------------------------------------------------
// artifact.inspect / artifact.grep（纯本地，零目标流量）
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactInspectParams {
    artifact_id: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactGrepParams {
    artifact_id: String,
    pattern: String,
    #[serde(default)]
    ignore_case: Option<bool>,
    #[serde(default)]
    max_matches: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
}

fn op_artifact_inspect(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: ArtifactInspectParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let artifact = match spill::load_artifact(state, &params.artifact_id) {
        Ok(Some(artifact)) => artifact,
        Ok(None) => return OpEnvelope::error(ErrorCode::NotFound, "工件不存在", tier),
        Err(message) => return OpEnvelope::error(ErrorCode::InternalError, message, tier),
    };
    let total = artifact.content.len() as u64;
    let offset = match params.offset {
        Some(offset) => offset,
        None => match decode_offset_cursor(params.cursor.as_deref()) {
            Ok(offset) => offset as u64,
            Err(message) => return OpEnvelope::error(ErrorCode::InvalidParams, message, tier),
        },
    };
    let offset = offset.min(total);
    let length = params.length.unwrap_or(4096).clamp(1, 64 * 1024);
    let end = (offset + length).min(total);
    let slice = &artifact.content[offset as usize..end as usize];
    let next_cursor = if end < total {
        Some(encode_cursor(&OffsetCursor { v: 1, offset: end }))
    } else {
        None
    };
    let meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        total_estimated: Some(total),
        ..OpMeta::default()
    };
    OpEnvelope::ok(
        json!({
            "artifactId": artifact.id,
            "offset": offset,
            "sizeBytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "mediaType": artifact.media_type,
            "dataB64": base64::engine::general_purpose::STANDARD.encode(slice),
        }),
        ExecutionMode::Local,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    )
}

fn op_artifact_grep(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: ArtifactGrepParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    let pattern = match regex::RegexBuilder::new(&params.pattern)
        .case_insensitive(params.ignore_case.unwrap_or(false))
        .build()
    {
        Ok(pattern) => pattern,
        Err(error) => {
            return OpEnvelope::error(
                ErrorCode::InvalidParams,
                format!("正则不合法：{error}"),
                tier,
            );
        }
    };
    let artifact = match spill::load_artifact(state, &params.artifact_id) {
        Ok(Some(artifact)) => artifact,
        Ok(None) => return OpEnvelope::error(ErrorCode::NotFound, "工件不存在", tier),
        Err(message) => return OpEnvelope::error(ErrorCode::InternalError, message, tier),
    };
    let start_line = match params.cursor.as_deref() {
        None => 1usize,
        Some(raw) => match decode_cursor::<GrepCursor>(raw) {
            Ok(decoded) if decoded.v == 1 => decoded.start_line.max(1),
            _ => return OpEnvelope::error(ErrorCode::InvalidParams, "无效的检索游标", tier),
        },
    };
    let max_matches = params.max_matches.unwrap_or(50).clamp(1, 500) as usize;
    let text = String::from_utf8_lossy(&artifact.content);
    let total_lines = text.lines().count();
    let mut matches = Vec::new();
    let mut byte_offset = 0usize;
    let mut next_cursor = None;
    'lines: for (index, raw_line) in text.split_inclusive('\n').enumerate() {
        let line_no = index + 1;
        let line_len = raw_line.len();
        if line_no >= start_line {
            let line_content = raw_line.trim_end_matches(['\n', '\r']);
            if pattern.is_match(line_content) {
                matches.push(GrepMatch {
                    path: artifact.id.clone(),
                    line: line_no,
                    offset: byte_offset,
                    snippet: truncate_chars(line_content.trim(), 200),
                });
                if matches.len() >= max_matches {
                    if line_no < total_lines {
                        next_cursor = Some(encode_cursor(&GrepCursor {
                            v: 1,
                            start_path: artifact.id.clone(),
                            start_line: line_no + 1,
                        }));
                    }
                    break 'lines;
                }
            }
        }
        byte_offset += line_len;
    }
    let meta = OpMeta {
        truncated: next_cursor.is_some(),
        next_cursor,
        total_estimated: Some(total_lines as u64),
        ..OpMeta::default()
    };
    OpEnvelope::ok(
        json!({
            "artifactId": artifact.id,
            "matches": matches,
            "matchCount": matches.len(),
        }),
        ExecutionMode::Local,
        tier,
        TrustLevel::UntrustedTargetData,
        meta,
    )
}

// ---------------------------------------------------------------------------
// job.status / job.cancel
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobParams {
    job_id: String,
}

fn op_job_status(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: JobParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    match jobs::get_job(state, &params.job_id) {
        Ok(Some(job)) => {
            let meta = OpMeta {
                job_id: Some(job.id.clone()),
                ..OpMeta::default()
            };
            OpEnvelope::ok(
                json!({ "job": job }),
                ExecutionMode::Local,
                tier,
                TrustLevel::LocalTrusted,
                meta,
            )
        }
        Ok(None) => OpEnvelope::error(ErrorCode::NotFound, "任务不存在", tier),
        Err(message) => OpEnvelope::error(ErrorCode::InternalError, message, tier),
    }
}

fn op_job_cancel(state: &AppState, request: &OpRequest) -> OpEnvelope {
    let tier = RiskTier::L1;
    let params: JobParams = match parse_params(&request.params, tier) {
        Ok(params) => params,
        Err(envelope) => return envelope,
    };
    match jobs::request_cancel(state, &params.job_id) {
        Ok(Some((job, active))) => {
            let meta = OpMeta {
                job_id: Some(job.id.clone()),
                ..OpMeta::default()
            };
            OpEnvelope::ok(
                json!({
                    "jobId": job.id,
                    "cancelRequested": active,
                    "status": job.status,
                }),
                ExecutionMode::Local,
                tier,
                TrustLevel::LocalTrusted,
                meta,
            )
        }
        Ok(None) => OpEnvelope::error(ErrorCode::NotFound, "任务不存在", tier),
        Err(message) => OpEnvelope::error(ErrorCode::InternalError, message, tier),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dosword_sdk::domain::{CreateShell, CreateWorkspace};
    use std::collections::HashMap;

    fn app_state() -> AppState {
        crate::test_app_state()
    }

    fn enable_network_and_scope(state: &AppState, scope: &str) {
        let mut database = state.database.lock().unwrap();
        let mut settings = database.get_settings().unwrap();
        settings.http_enabled = true;
        database.update_settings(&settings).unwrap();
        database
            .create_workspace(CreateWorkspace {
                name: "lab".into(),
                authorization_scope: scope.into(),
                expires_at: None,
            })
            .unwrap();
    }

    fn request(op: &str, params: Value) -> OpRequest {
        OpRequest {
            op: op.to_string(),
            session_id: None,
            params,
            idempotency_key: None,
            async_exec: false,
        }
    }

    struct FixtureSource {
        files: HashMap<String, String>,
        dirs: HashMap<String, Vec<FileEntry>>,
    }

    fn ensure_dir_entry(dirs: &mut HashMap<String, Vec<FileEntry>>, dir_path: &str) {
        let Some((parent, name)) = dir_path.rsplit_once('/') else {
            return;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        let list = dirs.entry(parent.to_string()).or_default();
        if !list.iter().any(|entry| entry.path == dir_path) {
            list.push(FileEntry {
                name: name.to_string(),
                path: dir_path.to_string(),
                is_dir: true,
                size: 0,
                modified: String::new(),
                perms: "755".to_string(),
            });
        }
    }

    impl FixtureSource {
        fn new(entries: &[(&str, &str)]) -> Self {
            let mut files = HashMap::new();
            let mut dirs: HashMap<String, Vec<FileEntry>> = HashMap::new();
            for (path, content) in entries {
                files.insert((*path).to_string(), (*content).to_string());
                let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let name = path.rsplit('/').next().unwrap_or(path);
                dirs.entry(if parent.is_empty() {
                    "/".to_string()
                } else {
                    parent.to_string()
                })
                .or_default()
                .push(FileEntry {
                    name: name.to_string(),
                    path: (*path).to_string(),
                    is_dir: false,
                    size: content.len() as u64,
                    modified: String::new(),
                    perms: "644".to_string(),
                });
                // 为每级父目录补上目录项（模拟真实 list_dir 的父子关系）
                let mut current = parent.to_string();
                while !current.is_empty() && current != "/" {
                    ensure_dir_entry(&mut dirs, &current);
                    current = current
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_string())
                        .unwrap_or_default();
                }
            }
            Self { files, dirs }
        }
    }

    impl GrepSource for FixtureSource {
        fn list_dir(&mut self, path: &str) -> Result<Vec<FileEntry>, String> {
            Ok(self.dirs.get(path).cloned().unwrap_or_default())
        }

        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
            self.files
                .get(path)
                .map(|text| text.as_bytes().to_vec())
                .ok_or_else(|| "not found".to_string())
        }
    }

    fn grep_limits(pattern: &str, glob: Option<&str>) -> GrepLimits {
        GrepLimits {
            max_matches: 50,
            max_scan_bytes: 1024 * 1024,
            max_files: 100,
            max_depth: 4,
            timeout: Duration::from_secs(5),
            glob: compile_glob(glob).unwrap(),
            pattern: Regex::new(pattern).unwrap(),
        }
    }

    #[test]
    fn page_slice_never_loses_items() {
        let items: Vec<u32> = (0..7).collect();
        let (page1, next1) = page_slice(&items, 0, 3);
        assert_eq!(page1, vec![0, 1, 2]);
        assert_eq!(next1, Some(3));
        let (page2, next2) = page_slice(&items, next1.unwrap(), 3);
        assert_eq!(page2, vec![3, 4, 5]);
        assert_eq!(next2, Some(6));
        let (page3, next3) = page_slice(&items, next2.unwrap(), 3);
        assert_eq!(page3, vec![6]);
        assert_eq!(next3, None);
    }

    #[test]
    fn cursor_round_trip_and_validation() {
        let encoded = encode_cursor(&OffsetCursor { v: 1, offset: 42 });
        assert_eq!(decode_offset_cursor(Some(&encoded)).unwrap(), 42);
        assert!(decode_offset_cursor(Some("not-base64!!")).is_err());
        let bad_version = encode_cursor(&OffsetCursor { v: 9, offset: 1 });
        assert!(decode_offset_cursor(Some(&bad_version)).is_err());
    }

    #[test]
    fn grep_finds_with_glob_and_resumes_with_cursor() {
        let mut source = FixtureSource::new(&[
            (
                "/app/config/application.yml",
                "user: root\npassword: hunter2\n",
            ),
            ("/app/.env", "password: secret\n"),
            ("/app/readme.txt", "password: ignored\n"),
        ]);
        let limits = grep_limits("password", Some("*.{yml,env}"));
        let started = Instant::now();
        let outcome = run_grep(&mut source, &limits, "/app", None, None, started);
        assert_eq!(outcome.matches.len(), 2, "{:?}", outcome.matches);
        assert!(!outcome.truncated);

        let mut limited = grep_limits("password", Some("*.{yml,env}"));
        limited.max_matches = 1;
        let first = run_grep(&mut source, &limited, "/app", None, None, started);
        assert_eq!(first.matches.len(), 1);
        assert!(first.truncated);
        let cursor = first.next_cursor.clone().expect("应有续检索游标");
        let decoded: GrepCursor = decode_cursor(&cursor).unwrap();
        let second = run_grep(
            &mut source,
            &limited,
            "/app",
            Some((decoded.start_path, decoded.start_line)),
            None,
            started,
        );
        assert_eq!(second.matches.len(), 1);
        assert_ne!(
            first.matches[0].path, second.matches[0].path,
            "续检索不应重复返回同一命中"
        );
    }

    #[test]
    fn grep_budget_exhaustion_stops_and_returns_cursor() {
        let mut source = FixtureSource::new(&[
            ("/app/a.txt", "password a\npassword b\n"),
            ("/app/b.txt", "password c\n"),
        ]);
        let mut limits = grep_limits("password", None);
        limits.max_scan_bytes = 10;
        let outcome = run_grep(&mut source, &limits, "/app", None, None, Instant::now());
        assert!(outcome.budget_exhausted, "预算耗尽应显式标记");
        assert!(outcome.truncated);
        assert!(outcome.next_cursor.is_some(), "预算耗尽应给可续游标");
        assert!(outcome.scanned_bytes <= 10);
    }

    #[test]
    fn grep_cancel_flag_stops_scan() {
        let mut source = FixtureSource::new(&[("/app/a.txt", "password a\n")]);
        let limits = grep_limits("password", None);
        let flag = AtomicBool::new(true);
        let outcome = run_grep(
            &mut source,
            &limits,
            "/app",
            None,
            Some(&flag),
            Instant::now(),
        );
        assert!(outcome.cancelled);
        assert!(outcome.matches.is_empty());
    }

    #[test]
    fn grep_spill_then_artifact_local_search_without_target() {
        let state = app_state();
        let outcome = GrepOutcome {
            matches: (0..30)
                .map(|index| GrepMatch {
                    path: "/app/a.txt".to_string(),
                    line: index + 1,
                    offset: index * 10,
                    snippet: format!("password line {index}"),
                })
                .collect(),
            truncated: false,
            total_candidates: 1,
            scanned_files: 1,
            ..GrepOutcome::default()
        };
        let envelope = grep_envelope(&state, outcome, true);
        assert_eq!(envelope.status, "ok");
        let artifact_id = envelope
            .meta
            .spill_artifact_id
            .clone()
            .expect("应返回旁路工件句柄");
        assert!(!envelope.meta.truncated, "工件完整保存时不算截断");
        assert!(envelope.data.get("matchesPreview").is_some());

        // 本地零目标流量检索：不需要 sessionId
        let grep = invoke(
            &state,
            &request(
                "artifact.grep",
                json!({ "artifactId": artifact_id, "pattern": "password line 2\\d" }),
            ),
        );
        assert_eq!(grep.status, "ok", "{:?}", grep);
        assert_eq!(grep.execution_mode, ExecutionMode::Local);
        assert_eq!(grep.data["matchCount"], 10, "{}", grep.data);

        let inspect = invoke(
            &state,
            &request(
                "artifact.inspect",
                json!({ "artifactId": artifact_id, "offset": 0, "length": 32 }),
            ),
        );
        assert_eq!(inspect.status, "ok");
        assert!(inspect.meta.next_cursor.is_some());
        assert!(inspect.meta.truncated);
    }

    #[test]
    fn net_probe_detects_open_local_port() {
        let state = app_state();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        enable_network_and_scope(&state, "127.0.0.1");
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_millis(300));
                drop(stream);
            }
        });
        let envelope = invoke(
            &state,
            &request(
                "net.probe",
                json!({
                    "targets": [{ "host": "127.0.0.1", "port": port }],
                    "timeoutMs": 800
                }),
            ),
        );
        assert_eq!(envelope.status, "ok", "{:?}", envelope);
        assert_eq!(
            envelope.data["results"][0]["open"], true,
            "{}",
            envelope.data
        );
        assert_eq!(envelope.meta.total_estimated, Some(1));
    }

    #[test]
    fn net_probe_rejects_metadata_target_even_when_unscoped_override() {
        let state = app_state();
        enable_network_and_scope(&state, "127.0.0.1");
        let envelope = invoke(
            &state,
            &request(
                "net.probe",
                json!({
                    "targets": [{ "host": "169.254.169.254", "port": 80 }],
                    "allowUnscoped": true
                }),
            ),
        );
        assert_eq!(envelope.status, "error");
        assert_eq!(envelope.error_code, Some(ErrorCode::PolicyDenied));
        assert!(
            envelope.data.to_string().contains("CLOUD_METADATA_BLOCKED"),
            "{}",
            envelope.data
        );
    }

    #[test]
    fn net_http_req_blocks_cloud_metadata_with_policy_envelope() {
        let state = app_state();
        enable_network_and_scope(&state, "*");
        let envelope = invoke(
            &state,
            &request(
                "net.http_req",
                json!({ "method": "GET", "url": "http://169.254.169.254/latest/meta-data/" }),
            ),
        );
        assert_eq!(envelope.status, "error");
        assert_eq!(envelope.error_code, Some(ErrorCode::PolicyDenied));
        assert_eq!(envelope.data["decision"], "DENY");
        assert_eq!(envelope.data["reason_code"], "CLOUD_METADATA_BLOCKED");
    }

    #[test]
    fn job_lifecycle_status_and_cancel() {
        let state = app_state();
        let job = jobs::create_job(&state, "fs.grep", "digest").unwrap();
        let flag = state.jobs.register(&job.id);
        jobs::mark_running(&state, &job.id).unwrap();
        let status = invoke(&state, &request("job.status", json!({ "jobId": job.id })));
        assert_eq!(status.status, "ok");
        assert_eq!(status.data["job"]["status"], "running");

        let cancel = invoke(&state, &request("job.cancel", json!({ "jobId": job.id })));
        assert_eq!(cancel.status, "ok");
        assert_eq!(cancel.data["cancelRequested"], true);
        assert!(flag.load(Ordering::SeqCst));

        let cancelled = OpEnvelope::error(ErrorCode::Cancelled, "任务已取消", RiskTier::L1);
        jobs::finish(&state, &job.id, &cancelled).unwrap();
        let after = jobs::get_job(&state, &job.id).unwrap().unwrap();
        assert_eq!(after.status, "cancelled");
        assert!(after.finished_at.is_some());
        let listed = jobs::list_jobs(&state, 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, job.id);
        assert_eq!(listed[0].status, "cancelled");
    }

    #[test]
    fn cancelled_flag_blocks_invoke_immediately() {
        let state = app_state();
        let flag = AtomicBool::new(true);
        let envelope = invoke_with_cancel(
            &state,
            &request("fs.list", json!({ "path": "/" })),
            Some(&flag),
        );
        assert_eq!(envelope.status, "error");
        assert_eq!(envelope.error_code, Some(ErrorCode::Cancelled));
    }

    #[test]
    fn fs_list_and_read_work_through_mock_session_with_meta() {
        let state = app_state();
        let workspace_id = {
            let mut database = state.database.lock().unwrap();
            database
                .create_workspace(CreateWorkspace {
                    name: "lab".into(),
                    authorization_scope: "127.0.0.1".into(),
                    expires_at: None,
                })
                .unwrap()
                .id
        };
        let shell = state
            .database
            .lock()
            .unwrap()
            .create_shell(
                CreateShell {
                    workspace_id,
                    name: "mock".into(),
                    endpoint: "mock://local".into(),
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
        let (_result, session_id) = crate::commands::connect_shell_impl(&state, &shell.id).unwrap();

        let list = invoke(
            &state,
            &OpRequest {
                op: "fs.list".into(),
                session_id: Some(session_id.clone()),
                params: json!({ "path": "/", "limit": 10 }),
                idempotency_key: None,
                async_exec: false,
            },
        );
        assert_eq!(list.status, "ok", "{:?}", list);
        assert_eq!(list.meta.total_estimated, Some(0));
        assert!(!list.meta.truncated);
        assert_eq!(list.trust_level, TrustLevel::UntrustedTargetData);

        let read = invoke(
            &state,
            &OpRequest {
                op: "fs.read".into(),
                session_id: Some(session_id),
                params: json!({ "path": "/etc/hosts" }),
                idempotency_key: None,
                async_exec: false,
            },
        );
        assert_eq!(read.status, "error");
        assert_eq!(read.error_code, Some(ErrorCode::NotSupported));
    }
}
