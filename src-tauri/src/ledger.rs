//! 哈希链审计账本（P1）。
//!
//! 追加式存储：每行都带 prev_hash 与 entry_hash，任何一行被改动都会
//! 在 verify 中被定位到断链序号。状态变更走「意图先行」两阶段：
//! 执行前先追加 PENDING，执行后追加 COMMITTED / FAILED（同一 op_id）。
//! 进程崩溃后遗留的 PENDING 由 reconcile_in_doubt 追加 IN_DOUBT 标记。
//!
//! 账本只存参数摘要（SHA-256）与短描述，不存凭据明文。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AppState;

/// 第一条记录的前驱哈希（64 个 0）。
pub fn genesis_hash() -> String {
    "0".repeat(64)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 一条账本记录（对外只读视图）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntry {
    pub seq: i64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub timestamp: String,
    pub engagement_id: String,
    pub trace_id: String,
    pub op_id: String,
    pub actor: String,
    pub target_instance_id: String,
    pub op: String,
    pub params_digest: String,
    pub policy_bundle: String,
    pub policy_id: String,
    pub decision: String,
    pub reason_code: String,
    pub phase: String,
    pub detail: String,
    pub artifacts: String,
    pub compensation: String,
    /// 本次操作依据的防御画像哈希（无画像时为空串）。
    pub defense_profile_hash: String,
}

/// 写入账本所需字段（seq / prev_hash / entry_hash / timestamp 由存储层补）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerDraft {
    pub engagement_id: String,
    pub trace_id: String,
    pub op_id: String,
    pub actor: String,
    pub target_instance_id: String,
    pub op: String,
    pub params_digest: String,
    pub policy_bundle: String,
    pub policy_id: String,
    pub decision: String,
    pub reason_code: String,
    pub phase: String,
    pub detail: String,
    pub artifacts: String,
    pub compensation: String,
    /// 本次操作依据的防御画像哈希（无画像时为空串）。
    pub defense_profile_hash: String,
}

/// 参与哈希的固定字段顺序（字段顺序即序列化顺序，不能随意调整）。
#[derive(Serialize)]
struct HashBody<'a> {
    seq: i64,
    timestamp: &'a str,
    engagement_id: &'a str,
    trace_id: &'a str,
    op_id: &'a str,
    actor: &'a str,
    target_instance_id: &'a str,
    op: &'a str,
    params_digest: &'a str,
    policy_bundle: &'a str,
    policy_id: &'a str,
    decision: &'a str,
    reason_code: &'a str,
    phase: &'a str,
    detail: &'a str,
    artifacts: &'a str,
    compensation: &'a str,
    /// 空串时跳过序列化：P1 写入的旧记录（迁移后该列为 ''）哈希不变。
    #[serde(skip_serializing_if = "str_is_empty")]
    defense_profile_hash: &'a str,
}

fn str_is_empty(value: &&str) -> bool {
    value.is_empty()
}

fn hash_body(prev_hash: &str, seq: i64, timestamp: &str, draft: &LedgerDraft) -> String {
    let body = HashBody {
        seq,
        timestamp,
        engagement_id: &draft.engagement_id,
        trace_id: &draft.trace_id,
        op_id: &draft.op_id,
        actor: &draft.actor,
        target_instance_id: &draft.target_instance_id,
        op: &draft.op,
        params_digest: &draft.params_digest,
        policy_bundle: &draft.policy_bundle,
        policy_id: &draft.policy_id,
        decision: &draft.decision,
        reason_code: &draft.reason_code,
        phase: &draft.phase,
        detail: &draft.detail,
        artifacts: &draft.artifacts,
        compensation: &draft.compensation,
        defense_profile_hash: &draft.defense_profile_hash,
    };
    let json = serde_json::to_string(&body).expect("账本哈希体序列化");
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(json.as_bytes());
    hex(&hasher.finalize())
}

/// 由一条已存记录重算 entry_hash（校验用）。
pub fn recompute_entry_hash(entry: &LedgerEntry) -> String {
    let draft = LedgerDraft {
        engagement_id: entry.engagement_id.clone(),
        trace_id: entry.trace_id.clone(),
        op_id: entry.op_id.clone(),
        actor: entry.actor.clone(),
        target_instance_id: entry.target_instance_id.clone(),
        op: entry.op.clone(),
        params_digest: entry.params_digest.clone(),
        policy_bundle: entry.policy_bundle.clone(),
        policy_id: entry.policy_id.clone(),
        decision: entry.decision.clone(),
        reason_code: entry.reason_code.clone(),
        phase: entry.phase.clone(),
        detail: entry.detail.clone(),
        artifacts: entry.artifacts.clone(),
        compensation: entry.compensation.clone(),
        defense_profile_hash: entry.defense_profile_hash.clone(),
    };
    hash_body(&entry.prev_hash, entry.seq, &entry.timestamp, &draft)
}

/// 计算新记录（未落盘）的 entry_hash。
pub fn compute_entry_hash(
    prev_hash: &str,
    seq: i64,
    timestamp: &str,
    draft: &LedgerDraft,
) -> String {
    hash_body(prev_hash, seq, timestamp, draft)
}

/// 追加一条账本记录（经 AppState 的数据库锁）。
///
/// 调用方**不得持有数据库锁**（AppState 锁序约定）。
pub fn append(state: &AppState, draft: &LedgerDraft) -> Result<LedgerEntry, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "数据库锁异常".to_string())?;
    database
        .append_ledger_entry(draft)
        .map_err(|error| error.to_string())
}

/// 校验结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerVerification {
    pub ok: bool,
    pub entries: u64,
    pub first_invalid_seq: Option<i64>,
    pub message: String,
}

/// 校验哈希链：序号连续、prev_hash 衔接、entry_hash 可重算。
pub fn verify(database: &crate::storage::Database) -> Result<LedgerVerification, String> {
    let entries = database
        .ledger_entries_ascending()
        .map_err(|error| error.to_string())?;
    let mut prev_hash = genesis_hash();
    for (index, entry) in entries.iter().enumerate() {
        let expected_seq = index as i64 + 1;
        if entry.seq != expected_seq {
            return Ok(LedgerVerification {
                ok: false,
                entries: entries.len() as u64,
                first_invalid_seq: Some(entry.seq),
                message: format!("序号不连续：期望 {expected_seq}，实际 {}", entry.seq),
            });
        }
        if entry.prev_hash != prev_hash {
            return Ok(LedgerVerification {
                ok: false,
                entries: entries.len() as u64,
                first_invalid_seq: Some(entry.seq),
                message: format!("prev_hash 断链于 seq {}", entry.seq),
            });
        }
        let recomputed = recompute_entry_hash(entry);
        if recomputed != entry.entry_hash {
            return Ok(LedgerVerification {
                ok: false,
                entries: entries.len() as u64,
                first_invalid_seq: Some(entry.seq),
                message: format!("entry_hash 不匹配于 seq {}", entry.seq),
            });
        }
        prev_hash = entry.entry_hash.clone();
    }
    Ok(LedgerVerification {
        ok: true,
        entries: entries.len() as u64,
        first_invalid_seq: None,
        message: format!("哈希链完整，共 {} 条记录", entries.len()),
    })
}

/// 找出悬而未决的 PENDING 记录（同 op_id 之后没有 COMMITTED / FAILED / IN_DOUBT）。
pub fn in_doubt(database: &crate::storage::Database) -> Result<Vec<LedgerEntry>, String> {
    let entries = database
        .ledger_entries_ascending()
        .map_err(|error| error.to_string())?;
    let mut open: std::collections::HashMap<String, LedgerEntry> = std::collections::HashMap::new();
    for entry in entries {
        match entry.phase.as_str() {
            "PENDING" => {
                open.insert(entry.op_id.clone(), entry);
            }
            "COMMITTED" | "FAILED" | "IN_DOUBT" => {
                open.remove(&entry.op_id);
            }
            _ => {}
        }
    }
    let mut out: Vec<LedgerEntry> = open.into_values().collect();
    out.sort_by_key(|entry| entry.seq);
    Ok(out)
}

/// 启动对账：为进程中断遗留的 PENDING 追加 IN_DOUBT 记录（幂等：追加后再查为空）。
pub fn reconcile_in_doubt(state: &AppState) -> Result<usize, String> {
    let pending = {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        in_doubt(&database)?
    };
    let mut marked = 0usize;
    for entry in pending {
        let draft = LedgerDraft {
            engagement_id: entry.engagement_id.clone(),
            trace_id: entry.trace_id.clone(),
            op_id: entry.op_id.clone(),
            actor: entry.actor.clone(),
            target_instance_id: entry.target_instance_id.clone(),
            op: entry.op.clone(),
            params_digest: entry.params_digest.clone(),
            policy_bundle: entry.policy_bundle.clone(),
            policy_id: entry.policy_id.clone(),
            decision: entry.decision.clone(),
            reason_code: entry.reason_code.clone(),
            phase: "IN_DOUBT".to_string(),
            detail: "进程中断：PENDING 未见终态，自动标记 IN_DOUBT".to_string(),
            artifacts: "{}".to_string(),
            compensation: "{}".to_string(),
            defense_profile_hash: entry.defense_profile_hash.clone(),
        };
        append(state, &draft)?;
        marked += 1;
    }
    Ok(marked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;

    fn sample_draft(phase: &str, op_id: &str) -> LedgerDraft {
        LedgerDraft {
            engagement_id: "local".into(),
            trace_id: "trace-1".into(),
            op_id: op_id.into(),
            actor: "human".into(),
            target_instance_id: "shell-1".into(),
            op: "os.exec".into(),
            params_digest: "abc".into(),
            policy_bundle: "dosword-default".into(),
            policy_id: "default".into(),
            decision: "ALLOW".into(),
            reason_code: "DEFAULT_ALLOW".into(),
            phase: phase.into(),
            detail: "id".into(),
            artifacts: "{}".into(),
            compensation: "{}".into(),
            defense_profile_hash: String::new(),
        }
    }

    #[test]
    fn hash_chain_appends_and_verifies() {
        let db = Database::open(":memory:").unwrap();
        let first = db
            .append_ledger_entry(&sample_draft("PENDING", "opp-1"))
            .unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.prev_hash, genesis_hash());
        let second = db
            .append_ledger_entry(&sample_draft("COMMITTED", "opp-1"))
            .unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(second.prev_hash, first.entry_hash);
        let result = verify(&db).unwrap();
        assert!(result.ok, "{}", result.message);
        assert_eq!(result.entries, 2);
    }

    #[test]
    fn tampering_is_detected() {
        let db = Database::open(":memory:").unwrap();
        db.append_ledger_entry(&sample_draft("PENDING", "opp-1"))
            .unwrap();
        db.append_ledger_entry(&sample_draft("COMMITTED", "opp-1"))
            .unwrap();
        db.connection_for_test()
            .execute(
                "UPDATE ledger_entries SET detail = 'tampered' WHERE seq = 1",
                [],
            )
            .unwrap();
        let result = verify(&db).unwrap();
        assert!(!result.ok);
        assert_eq!(result.first_invalid_seq, Some(1));
        assert!(result.message.contains("entry_hash"), "{}", result.message);
    }

    #[test]
    fn open_pending_is_in_doubt_after_restart() {
        let db = Database::open(":memory:").unwrap();
        db.append_ledger_entry(&sample_draft("PENDING", "opp-1"))
            .unwrap();
        db.append_ledger_entry(&sample_draft("PENDING", "opp-2"))
            .unwrap();
        db.append_ledger_entry(&sample_draft("COMMITTED", "opp-2"))
            .unwrap();
        let open = in_doubt(&db).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].op_id, "opp-1");
    }
}
