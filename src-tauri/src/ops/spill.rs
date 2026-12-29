//! P3 旁路工件库（Spill Artifacts）。
//!
//! 大结果不塞进对话/上下文，而是落到本地 SQLite 的 `spill_artifacts` 表，
//! 只把句柄（artifact id + SHA-256 + 尺寸 + 预览头）回给调用方；后续用
//! `artifact.inspect` / `artifact.grep` 在**本地零目标流量**下反复筛选。

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::AppState;

/// 单个工件最多存储的字节数（超出部分截断并置 truncated）。
pub const MAX_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
/// 预览头最多保留的字符数。
pub const PREVIEW_HEAD_CHARS: usize = 240;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpillArtifactMeta {
    pub artifact_id: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub preview_head: String,
    /// 原始数据超过 [`MAX_ARTIFACT_BYTES`]，只存了前缀。
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct StoredArtifact {
    pub id: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub preview: String,
    pub created_at: String,
    pub content: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn preview_head(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).into_owned();
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(PREVIEW_HEAD_CHARS).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// 写入一个旁路工件（超出上限时截断）。返回句柄元数据。
pub fn store_artifact(
    state: &AppState,
    media_type: &str,
    bytes: &[u8],
) -> Result<SpillArtifactMeta, String> {
    let truncated = bytes.len() > MAX_ARTIFACT_BYTES;
    let stored = &bytes[..bytes.len().min(MAX_ARTIFACT_BYTES)];
    let sha256 = hex(&sha2::Sha256::digest(stored));
    let preview = preview_head(stored);
    let artifact_id = format!("art_{}", uuid::Uuid::new_v4().simple());
    let created_at = chrono::Utc::now().to_rfc3339();
    {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .insert_spill_artifact(
                &artifact_id,
                &created_at,
                media_type,
                &sha256,
                stored.len() as u64,
                &preview,
                stored,
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(SpillArtifactMeta {
        artifact_id,
        media_type: media_type.to_string(),
        sha256,
        size_bytes: stored.len() as u64,
        preview_head: preview,
        truncated,
    })
}

/// 按 id 读取工件；不存在时返回 None。
pub fn load_artifact(
    state: &AppState,
    artifact_id: &str,
) -> Result<Option<StoredArtifact>, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .get_spill_artifact(artifact_id)
        .map_err(|error| error.to_string())
}
