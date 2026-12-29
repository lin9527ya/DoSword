//! P2 运行时与防御画像探针。
//!
//! 设计要点（对应 docs/5）：
//! - 按噪声梯度分三级：T0 只用协议探测回包做纯内存自省；T1 通过既有文件读原语读取
//!   `/proc/self/*` 等低敏视图；T2 才做主机全景（枚举 `/proc/<pid>/comm`），且必须
//!   经策略网关人工审批。
//! - **零子进程**：整个模块不出现任何进程派生调用，所有采集都走协议原生能力。
//! - 结构化输出：只保留归一化后的布尔/枚举/组件名，不把环境变量原文、原始文件内容
//!   或进程列表写进画像；可疑信号只留下脱敏后的类别标签。
//! - 画像带版本号、SHA-256 哈希、TTL；写入时写账本 `profile.refresh`（带
//!   `defense_profile_hash`）；`deception_score` 超阈值直接触发策略网关 FROZEN。
//! - 策略网关消费画像：缺失/过期 → 收紧为 HITL；RASP 命中 → 锁 OS exec；
//!   只读根/ FIM → 锁磁盘写；未知防御信号 → 升级为 HITL。

use std::collections::BTreeSet;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};

use dosword_sdk::domain::ProbeResult;

use crate::AppState;
use crate::ledger::{self, LedgerDraft};
use crate::policy::CircuitState;

/// 画像契约版本（字段变更时递增）。
pub const PROFILE_SCHEMA_VERSION: u32 = 1;
/// 默认 TTL（秒）：过期后策略网关对 L2/L3 操作收紧为 HITL。
pub const DEFAULT_TTL_SECS: u64 = 600;
/// 欺骗分达到该阈值触发全局 FROZEN。
pub const DECEPTION_FREEZE_THRESHOLD: u8 = 65;
/// 单个 /proc 文本文件的读取预算（字节）。
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// 已知 RASP / 语言级安全模块标识（小写子串匹配）。
const RASP_TOKENS: &[&str] = &[
    "openrasp",
    "open_rasp",
    "dongtai",
    "snuffleupagus",
    "suhosin",
    "jrasp",
    "rasp-cloud",
    "rasp_cloud",
];

/// 已知 EDR / 主机安全代理标识（小写子串匹配）。
const EDR_TOKENS: &[&str] = &[
    "falcon",
    "sentinelone",
    "sentinel-agent",
    "wazuh",
    "osquery",
    "falco",
    "crowdstrike",
    "cylance",
    "carbonblack",
    "cbdefense",
    "aegis",
    "aliyun-service",
    "yunjing",
    "qingteng",
    "edr-agent",
    "edr_agent",
];

/// PHP 命令执行函数全集：全部被 disable_functions 禁用才算「执行被锁」。
const EXEC_FUNCS: &[&str] = &[
    "shell_exec",
    "exec",
    "system",
    "passthru",
    "popen",
    "proc_open",
];

/// 蜜罐/欺骗信号关键词（环境变量名或值中出现即计分）。
const DECEPTION_MARKERS: &[&str] = &[
    "honeypot",
    "honeytoken",
    "canary",
    "decoy",
    "deception",
    "trap_token",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProbeTier {
    T0,
    T1,
    T2,
}

impl ProbeTier {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "T0" => Some(ProbeTier::T0),
            "T1" => Some(ProbeTier::T1),
            "T2" => Some(ProbeTier::T2),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ProbeTier::T0 => "T0",
            ProbeTier::T1 => "T1",
            ProbeTier::T2 => "T2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    /// 运行时族（php / jsp / aspx / python / node / asp）。
    pub family: String,
    pub version: String,
    pub sapi: String,
    pub arch: String,
    pub os: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Defenses {
    pub rasp_detected: bool,
    pub rasp_evidence: Vec<String>,
    /// 命令执行会被 RASP / disable_functions 拦截（策略网关据此锁 os.exec）。
    pub exec_hooked: bool,
    /// 磁盘写不可用或被严格监控（只读根 / FIM）。
    pub fs_write_blocked: bool,
    pub readonly_root: bool,
    pub fim_detected: bool,
    pub seccomp_enabled: bool,
    pub container_detected: bool,
    pub edr_detected: bool,
    pub edr_evidence: Vec<String>,
    /// 看到了防御迹象但无法归类（保守升级为 HITL，而不是当作无防御）。
    pub unknown_defense_detected: bool,
    pub unknown_evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenseProfile {
    pub schema_version: u32,
    pub tier: ProbeTier,
    pub collected_at: String,
    pub runtime: RuntimeInfo,
    pub defenses: Defenses,
    pub deception_score: u8,
    pub deception_evidence: Vec<String>,
}

impl DefenseProfile {
    /// 画像内容哈希（canonical JSON + SHA-256）。
    pub fn hash(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        crate::policy::sha256_hex(&crate::policy::normalize::canonical_json(&value))
    }
}

/// T1 低敏自省视图（`/proc/self/*` 等，原始文本只在派生时短暂存在，不落库）。
#[derive(Debug, Clone, Default)]
pub struct T1Snapshot {
    pub maps: Option<String>,
    pub status: Option<String>,
    pub cgroup: Option<String>,
    pub mountinfo: Option<String>,
    pub environ: Option<String>,
}

/// T2 主机全景（只保留进程名，派生后只存命中的 EDR 进程名）。
#[derive(Debug, Clone, Default)]
pub struct T2Snapshot {
    pub process_names: Vec<String>,
}

/// 目标文件读取抽象：生产实现走协议原生 `read_file`/`list_dir`，测试用 fixture。
pub trait TargetTextSource {
    fn read_text(&mut self, path: &str) -> Option<String>;
    fn list_dir(&mut self, path: &str) -> Vec<String> {
        let _ = path;
        Vec::new()
    }
}

/// T1：读取本进程低敏视图。
pub fn collect_t1(source: &mut dyn TargetTextSource) -> T1Snapshot {
    T1Snapshot {
        maps: source.read_text("/proc/self/maps"),
        status: source.read_text("/proc/self/status"),
        cgroup: source.read_text("/proc/self/cgroup"),
        mountinfo: source.read_text("/proc/self/mountinfo"),
        environ: source.read_text("/proc/self/environ"),
    }
}

/// T2：枚举 `/proc` 下有限个进程名（最多 32 个，只读 `comm`）。
pub fn collect_t2(source: &mut dyn TargetTextSource) -> T2Snapshot {
    let mut pids: Vec<String> = source
        .list_dir("/proc")
        .into_iter()
        .filter(|name| !name.is_empty() && name.chars().all(|ch| ch.is_ascii_digit()))
        .collect();
    pids.sort_by_key(|name| name.parse::<u32>().unwrap_or(u32::MAX));
    let mut process_names = Vec::new();
    for pid in pids.into_iter().take(32) {
        if let Some(comm) = source.read_text(&format!("/proc/{pid}/comm")) {
            let name = comm.trim().to_string();
            if !name.is_empty() {
                process_names.push(name);
            }
        }
    }
    T2Snapshot { process_names }
}

fn sanitize_key(key: &str) -> String {
    key.to_ascii_lowercase()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .take(32)
        .collect()
}

fn note_deception(
    label: &str,
    key: &str,
    value: &str,
    score: &mut u32,
    evidence: &mut BTreeSet<String>,
) {
    let key_lower = key.to_ascii_lowercase();
    let value_lower = value.to_ascii_lowercase();
    let combined = format!("{key_lower}={value_lower}");
    let safe_key = sanitize_key(key);
    if combined.contains("canarytoken") {
        if evidence.insert(format!("{label}:{safe_key}:canary_token")) {
            *score = score.saturating_add(50);
        }
        return;
    }
    for marker in DECEPTION_MARKERS {
        if combined.contains(marker) && evidence.insert(format!("{label}:{safe_key}:{marker}")) {
            *score = score.saturating_add(30);
        }
    }
}

fn scan_option_value(
    origin: &str,
    key_lower: &str,
    value_lower: &str,
    defenses: &mut Defenses,
    rasp: &mut BTreeSet<String>,
    edr: &mut BTreeSet<String>,
    unknown: &mut BTreeSet<String>,
) {
    let mut matched = false;
    for token in RASP_TOKENS {
        if value_lower.contains(token) {
            defenses.rasp_detected = true;
            rasp.insert(format!("{origin}:{key_lower}:{token}"));
            matched = true;
        }
    }
    for token in EDR_TOKENS {
        if value_lower.contains(token) {
            defenses.edr_detected = true;
            edr.insert(format!("{origin}:{key_lower}:{token}"));
            matched = true;
        }
    }
    let preload_key = key_lower == "ld_preload";
    if !matched
        && (value_lower.contains("-javaagent") || preload_key || value_lower.contains("ld_preload"))
    {
        unknown.insert(format!("{origin}:{key_lower}:unrecognized"));
    }
}

/// 由 T0 探测结果与可选 T1 / T2 快照派生防御画像。
pub fn derive_profile(
    family: &str,
    probe: Option<&ProbeResult>,
    t1: Option<&T1Snapshot>,
    t2: Option<&T2Snapshot>,
    tier: ProbeTier,
    collected_at: String,
) -> DefenseProfile {
    let mut defenses = Defenses::default();
    let mut rasp_evidence: BTreeSet<String> = BTreeSet::new();
    let mut edr_evidence: BTreeSet<String> = BTreeSet::new();
    let mut unknown_evidence: BTreeSet<String> = BTreeSet::new();
    let mut deception_evidence: BTreeSet<String> = BTreeSet::new();
    let mut deception_score: u32 = 0;

    let runtime = match probe {
        Some(probe) => RuntimeInfo {
            family: family.to_ascii_lowercase(),
            version: probe.info.get("PHP_VERSION").cloned().unwrap_or_default(),
            sapi: probe.php_sapi.clone(),
            arch: probe.arch.clone(),
            os: probe.server.clone(),
        },
        None => RuntimeInfo {
            family: family.to_ascii_lowercase(),
            ..RuntimeInfo::default()
        },
    };

    // ---- T0：探测回包（纯内存，不额外发包）----
    if let Some(probe) = probe {
        for extension in &probe.extensions {
            let lower = extension.to_ascii_lowercase();
            for token in RASP_TOKENS {
                if lower.contains(token) {
                    defenses.rasp_detected = true;
                    rasp_evidence.insert(format!("ext:{lower}"));
                }
            }
        }
        let disabled: Vec<String> = probe
            .disable_functions
            .split(',')
            .map(|item| item.trim().to_ascii_lowercase())
            .filter(|item| !item.is_empty())
            .collect();
        if !disabled.is_empty()
            && EXEC_FUNCS
                .iter()
                .all(|func| disabled.iter().any(|item| item == func))
        {
            defenses.exec_hooked = true;
            rasp_evidence.insert("disable_functions:all_exec".to_string());
        }
        for (key, value) in &probe.info {
            let key_lower = key.to_ascii_lowercase();
            note_deception(
                "info",
                key,
                value,
                &mut deception_score,
                &mut deception_evidence,
            );
            let option_like = key_lower.contains("java")
                || key_lower.contains("catalina")
                || key_lower.contains("ld_preload")
                || key_lower.contains("opts");
            if option_like {
                scan_option_value(
                    "info",
                    &key_lower,
                    &value.to_ascii_lowercase(),
                    &mut defenses,
                    &mut rasp_evidence,
                    &mut edr_evidence,
                    &mut unknown_evidence,
                );
            }
        }
    }

    // ---- T1：/proc/self/* 低敏视图 ----
    if let Some(t1) = t1 {
        if let Some(maps) = &t1.maps {
            let lower = maps.to_ascii_lowercase();
            for token in RASP_TOKENS {
                if lower.contains(token) {
                    defenses.rasp_detected = true;
                    rasp_evidence.insert(format!("maps:{token}"));
                }
            }
            for token in EDR_TOKENS {
                if lower.contains(token) {
                    defenses.edr_detected = true;
                    edr_evidence.insert(format!("maps:{token}"));
                }
            }
        }
        if let Some(environ) = &t1.environ {
            for entry in environ.split('\0') {
                let Some((key, value)) = entry.split_once('=') else {
                    continue;
                };
                let key_lower = key.to_ascii_lowercase();
                note_deception(
                    "environ",
                    key,
                    value,
                    &mut deception_score,
                    &mut deception_evidence,
                );
                if key_lower == "ld_preload" && !value.trim().is_empty() {
                    scan_option_value(
                        "environ",
                        "ld_preload",
                        &value.to_ascii_lowercase(),
                        &mut defenses,
                        &mut rasp_evidence,
                        &mut edr_evidence,
                        &mut unknown_evidence,
                    );
                }
                if (key_lower.contains("java") || key_lower.contains("opts"))
                    && value.to_ascii_lowercase().contains("-javaagent")
                {
                    scan_option_value(
                        "environ",
                        &key_lower,
                        &value.to_ascii_lowercase(),
                        &mut defenses,
                        &mut rasp_evidence,
                        &mut edr_evidence,
                        &mut unknown_evidence,
                    );
                }
            }
        }
        if let Some(status) = &t1.status {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Seccomp:") {
                    let mode = rest.trim().parse::<u32>().unwrap_or(0);
                    if mode != 0 {
                        defenses.seccomp_enabled = true;
                    }
                }
            }
        }
        if let Some(cgroup) = &t1.cgroup {
            let lower = cgroup.to_ascii_lowercase();
            if ["docker", "kubepods", "containerd", "lxc", "podman"]
                .iter()
                .any(|token| lower.contains(token))
            {
                defenses.container_detected = true;
            }
        }
        if let Some(mountinfo) = &t1.mountinfo {
            for line in mountinfo.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() >= 6
                    && fields[4] == "/"
                    && fields[5].split(',').any(|option| option == "ro")
                {
                    defenses.readonly_root = true;
                }
            }
        }
    }

    // ---- T2：主机全景（只认已知 EDR 进程名）----
    if let Some(t2) = t2 {
        for name in &t2.process_names {
            let lower = name.trim().to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            for token in EDR_TOKENS {
                if lower.contains(token) {
                    defenses.edr_detected = true;
                    edr_evidence.insert(format!("proc:{lower}"));
                }
            }
        }
    }

    if defenses.rasp_detected {
        // RASP 可能 hook 了命令执行：保守按「执行被锁」处理，策略网关会禁止 os.exec。
        defenses.exec_hooked = true;
    }
    defenses.fs_write_blocked = defenses.readonly_root || defenses.fim_detected;
    defenses.unknown_defense_detected = !unknown_evidence.is_empty();

    let cap = |set: BTreeSet<String>| -> Vec<String> { set.into_iter().take(16).collect() };
    defenses.rasp_evidence = cap(rasp_evidence);
    defenses.edr_evidence = cap(edr_evidence);
    defenses.unknown_evidence = cap(unknown_evidence);
    let deception_score = deception_score.min(100) as u8;

    DefenseProfile {
        schema_version: PROFILE_SCHEMA_VERSION,
        tier,
        collected_at,
        runtime,
        defenses,
        deception_score,
        deception_evidence: deception_evidence.into_iter().take(16).collect(),
    }
}

/// 落库后的画像。
#[derive(Debug, Clone)]
pub struct StoredProfile {
    pub target_instance_id: String,
    pub endpoint: String,
    pub profile: DefenseProfile,
    pub profile_hash: String,
    pub ttl_sec: u64,
    pub collected_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileView {
    pub target_instance_id: String,
    pub endpoint: String,
    pub profile: DefenseProfile,
    pub profile_hash: String,
    pub ttl_sec: u64,
    pub collected_at: String,
    pub expires_at: String,
    pub fresh: bool,
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|time| time.with_timezone(&Utc))
}

pub fn is_fresh(stored: &StoredProfile) -> bool {
    parse_time(&stored.expires_at)
        .map(|expires| Utc::now() < expires)
        .unwrap_or(false)
}

impl StoredProfile {
    pub fn view(&self) -> ProfileView {
        ProfileView {
            target_instance_id: self.target_instance_id.clone(),
            endpoint: self.endpoint.clone(),
            profile: self.profile.clone(),
            profile_hash: self.profile_hash.clone(),
            ttl_sec: self.ttl_sec,
            collected_at: self.collected_at.clone(),
            expires_at: self.expires_at.clone(),
            fresh: is_fresh(self),
        }
    }
}

/// 策略网关消费的画像视图（只带裁决需要的字段）。
#[derive(Debug, Clone, Default)]
pub struct ProfileContext {
    /// 该操作是否有可用的目标画像作用域（无 Shell 绑定的操作不适用）。
    pub applicable: bool,
    pub fresh: bool,
    pub profile_hash: String,
    pub deception_score: u8,
    pub exec_locked: bool,
    pub fs_write_locked: bool,
    pub unknown_defense_detected: bool,
}

impl ProfileContext {
    pub fn not_applicable() -> Self {
        Self::default()
    }

    fn unknown() -> Self {
        Self {
            applicable: true,
            fresh: false,
            ..Self::default()
        }
    }
}

/// 读取某 Shell 当前的画像上下文（缺画像 / 过期 / 读库失败一律按不可信处理）。
pub fn context_for(state: &AppState, shell_id: Option<&str>) -> ProfileContext {
    let Some(shell_id) = shell_id.filter(|id| !id.is_empty()) else {
        return ProfileContext::not_applicable();
    };
    let stored = {
        match state.database.lock() {
            Ok(database) => match database.defense_profile(shell_id) {
                Ok(stored) => stored,
                Err(_) => return ProfileContext::unknown(),
            },
            Err(_) => return ProfileContext::unknown(),
        }
    };
    match stored {
        None => ProfileContext::unknown(),
        Some(stored) => {
            let defenses = &stored.profile.defenses;
            ProfileContext {
                applicable: true,
                fresh: is_fresh(&stored),
                profile_hash: stored.profile_hash.clone(),
                deception_score: stored.profile.deception_score,
                exec_locked: defenses.exec_hooked,
                fs_write_locked: defenses.fs_write_blocked,
                unknown_defense_detected: defenses.unknown_defense_detected,
            }
        }
    }
}

/// 存储画像并写账本。`deception_score` 超阈值会把策略网关置为 FROZEN。
pub fn store_profile(
    state: &AppState,
    shell_id: &str,
    endpoint: &str,
    profile: DefenseProfile,
    ttl_sec: u64,
) -> Result<StoredProfile, String> {
    let profile_hash = profile.hash();
    let collected_at = profile.collected_at.clone();
    let collected = parse_time(&collected_at).unwrap_or_else(Utc::now);
    let expires_at = (collected + ChronoDuration::seconds(ttl_sec as i64)).to_rfc3339();
    let stored = StoredProfile {
        target_instance_id: shell_id.to_string(),
        endpoint: endpoint.to_string(),
        profile,
        profile_hash: profile_hash.clone(),
        ttl_sec,
        collected_at: collected_at.clone(),
        expires_at,
    };
    {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .upsert_defense_profile(&stored)
            .map_err(|error| error.to_string())?;
    }
    if stored.profile.deception_score >= DECEPTION_FREEZE_THRESHOLD {
        state.policy.set_circuit(CircuitState::Frozen);
    }
    let short_hash: String = profile_hash.chars().take(16).collect();
    let draft = LedgerDraft {
        engagement_id: "local".to_string(),
        trace_id: uuid::Uuid::new_v4().simple().to_string(),
        op_id: uuid::Uuid::new_v4().simple().to_string(),
        actor: "system".to_string(),
        target_instance_id: shell_id.to_string(),
        op: "profile.refresh".to_string(),
        params_digest: crate::policy::sha256_hex(&format!(
            "{shell_id}:{profile_hash}:{collected_at}"
        )),
        policy_bundle: state.policy.bundle_name().to_string(),
        policy_id: "profile.refresh".to_string(),
        decision: "ALLOW".to_string(),
        reason_code: "PROFILE_COLLECTED".to_string(),
        phase: "COMMITTED".to_string(),
        detail: format!(
            "tier={} hash={} deception={} unknown_defense={}",
            stored.profile.tier.as_str(),
            short_hash,
            stored.profile.deception_score,
            stored.profile.defenses.unknown_defense_detected
        ),
        artifacts: "{}".to_string(),
        compensation: "{}".to_string(),
        defense_profile_hash: profile_hash,
    };
    ledger::append(state, &draft)?;
    Ok(stored)
}

/// 异常反馈：把目标的画像提前置为过期（下一次 L2/L3 操作会被收紧为 HITL，
/// 迫使操作员刷新画像后再继续）。返回是否真的更新了画像。
pub fn mark_anomaly(state: &AppState, shell_id: &str, status: u16) -> Result<bool, String> {
    if shell_id.is_empty() {
        return Ok(false);
    }
    let stored = {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .defense_profile(shell_id)
            .map_err(|error| error.to_string())?
    };
    let Some(stored) = stored else {
        return Ok(false);
    };
    let now = Utc::now().to_rfc3339();
    let updated = {
        let database = state
            .database
            .lock()
            .map_err(|_| "数据库锁异常".to_string())?;
        database
            .expire_defense_profile(shell_id, &now)
            .map_err(|error| error.to_string())?
    };
    if updated == 0 {
        return Ok(false);
    }
    let draft = LedgerDraft {
        engagement_id: "local".to_string(),
        trace_id: uuid::Uuid::new_v4().simple().to_string(),
        op_id: uuid::Uuid::new_v4().simple().to_string(),
        actor: "system".to_string(),
        target_instance_id: shell_id.to_string(),
        op: "profile.anomaly".to_string(),
        params_digest: crate::policy::sha256_hex(&format!("{shell_id}:{status}:{now}")),
        policy_bundle: state.policy.bundle_name().to_string(),
        policy_id: "profile.anomaly".to_string(),
        decision: "ALLOW".to_string(),
        reason_code: "ANOMALY_REQUIRES_REPROBE".to_string(),
        phase: "COMMITTED".to_string(),
        detail: format!("http_status={status} profile marked stale"),
        artifacts: "{}".to_string(),
        compensation: "{}".to_string(),
        defense_profile_hash: stored.profile_hash.clone(),
    };
    ledger::append(state, &draft)?;
    Ok(true)
}

/// 由协议探测回包记录 T0 画像（连接 / 探活成功时自动调用）。
pub fn record_t0(
    state: &AppState,
    shell_id: &str,
    endpoint: &str,
    family: &str,
    probe: &ProbeResult,
) -> Result<StoredProfile, String> {
    let collected_at = Utc::now().to_rfc3339();
    let profile = derive_profile(family, Some(probe), None, None, ProbeTier::T0, collected_at);
    store_profile(state, shell_id, endpoint, profile, DEFAULT_TTL_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Caller, GateRequest, begin};
    use serde_json::json;

    fn fixture_probe(
        extensions: &[&str],
        disable_functions: &str,
        info: &[(&str, &str)],
    ) -> ProbeResult {
        ProbeResult {
            status: "online".into(),
            server: "Linux 6.6 x86_64".into(),
            web_server: "nginx".into(),
            runtime: String::new(),
            current_dir: "/var/www".into(),
            separator: "/".into(),
            message: "ok".into(),
            php_sapi: "fpm-fcgi".into(),
            arch: "x86_64".into(),
            extensions: extensions.iter().map(|item| item.to_string()).collect(),
            disable_functions: disable_functions.into(),
            info: info
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            capabilities: None,
        }
    }

    fn gate_with_shell(op: &str, shell_id: &str, params: serde_json::Value) -> GateRequest {
        GateRequest::new(op, Caller::Human, params).session(
            shell_id,
            "ws-1",
            "http://target.example/x.php",
        )
    }

    #[test]
    fn t0_detects_rasp_extension_and_full_exec_disable() {
        let probe = fixture_probe(
            &["snuffleupagus", "json"],
            "shell_exec,exec,system,passthru,popen,proc_open",
            &[],
        );
        let profile = derive_profile(
            "php",
            Some(&probe),
            None,
            None,
            ProbeTier::T0,
            Utc::now().to_rfc3339(),
        );
        assert!(profile.defenses.rasp_detected);
        assert!(profile.defenses.exec_hooked);
        assert!(!profile.defenses.fs_write_blocked);
        assert!(!profile.defenses.unknown_defense_detected);
        assert!(
            profile
                .defenses
                .rasp_evidence
                .contains(&"ext:snuffleupagus".to_string())
        );
    }

    #[test]
    fn t0_partial_disable_functions_does_not_lock_exec() {
        let probe = fixture_probe(&[], "shell_exec", &[]);
        let profile = derive_profile(
            "php",
            Some(&probe),
            None,
            None,
            ProbeTier::T0,
            Utc::now().to_rfc3339(),
        );
        assert!(!profile.defenses.exec_hooked);
    }

    #[test]
    fn t1_detects_readonly_root_seccomp_container_and_maps() {
        let t1 = T1Snapshot {
            maps: Some("/usr/lib/libopenrasp.so\n/usr/lib/libc.so".into()),
            status: Some("Name:\tphp\nSeccomp:\t2\n".into()),
            cgroup: Some("0::/kubepods.slice/pod123".into()),
            mountinfo: Some("100 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw\n".into()),
            environ: None,
        };
        let profile = derive_profile(
            "php",
            None,
            Some(&t1),
            None,
            ProbeTier::T1,
            Utc::now().to_rfc3339(),
        );
        assert!(profile.defenses.rasp_detected);
        assert!(profile.defenses.exec_hooked);
        assert!(profile.defenses.readonly_root);
        assert!(profile.defenses.fs_write_blocked);
        assert!(profile.defenses.seccomp_enabled);
        assert!(profile.defenses.container_detected);
    }

    #[test]
    fn t1_unknown_preload_marks_unknown_defense() {
        let t1 = T1Snapshot {
            environ: Some("LD_PRELOAD=/opt/vendor/libguard.so\0PATH=/usr/bin".into()),
            ..T1Snapshot::default()
        };
        let profile = derive_profile(
            "php",
            None,
            Some(&t1),
            None,
            ProbeTier::T1,
            Utc::now().to_rfc3339(),
        );
        assert!(profile.defenses.unknown_defense_detected);
        assert!(
            profile
                .defenses
                .unknown_evidence
                .iter()
                .any(|item| item.contains("ld_preload"))
        );
    }

    #[test]
    fn t2_detects_edr_process_name() {
        let t2 = T2Snapshot {
            process_names: vec!["falcon-sensor".into(), "nginx".into(), "php-fpm".into()],
        };
        let profile = derive_profile(
            "php",
            None,
            None,
            Some(&t2),
            ProbeTier::T2,
            Utc::now().to_rfc3339(),
        );
        assert!(profile.defenses.edr_detected);
        assert!(
            profile
                .defenses
                .edr_evidence
                .iter()
                .any(|item| item.contains("falcon"))
        );
    }

    #[test]
    fn honeypot_fixture_sets_high_deception_score_and_freezes() {
        let state = crate::test_app_state();
        let probe = fixture_probe(
            &[],
            "",
            &[
                ("CANARY_URL", "http://abc.canarytokens.com/x"),
                ("HONEYPOT_MODE", "1"),
            ],
        );
        let profile = derive_profile(
            "php",
            Some(&probe),
            None,
            None,
            ProbeTier::T0,
            Utc::now().to_rfc3339(),
        );
        assert!(
            profile.deception_score >= DECEPTION_FREEZE_THRESHOLD,
            "score={} evidence={:?}",
            profile.deception_score,
            profile.deception_evidence
        );
        let stored = store_profile(
            &state,
            "shell-1",
            "http://target.example/x.php",
            profile,
            3600,
        )
        .unwrap();
        assert!(stored.profile.deception_score >= DECEPTION_FREEZE_THRESHOLD);
        assert_eq!(
            state.policy.circuit_state(),
            CircuitState::Frozen,
            "欺骗分超阈值必须触发全局 FROZEN"
        );
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-1", json!({"path": "/tmp/a"})),
        )
        .expect_err("冻结后应拒绝");
        assert!(error.contains("SUSPECTED_HONEYPOT_OR_IPI"), "{error}");
    }

    #[test]
    fn ttl_expiry_tightens_gate_and_fresh_profile_stamps_ledger() {
        let state = crate::test_app_state();
        let collected_at = (Utc::now() - ChronoDuration::seconds(60)).to_rfc3339();
        let profile = derive_profile("php", None, None, None, ProbeTier::T0, collected_at);
        let stored = store_profile(
            &state,
            "shell-ttl",
            "http://target.example/x.php",
            profile,
            60,
        )
        .unwrap();
        assert!(
            !is_fresh(&stored),
            "TTL 已过（collected_at=now-60, ttl=60）"
        );
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-ttl", json!({"path": "/tmp/a"})),
        )
        .expect_err("过期画像应把 ALLOW 收紧为 HITL");
        assert!(error.contains("HITL_REQUIRE"), "{error}");
        assert!(error.contains("DEFENSE_PROFILE_EXPIRED"), "{error}");

        // 新画像：放行，并把画像哈希写进账本（PENDING）
        let fresh_at = Utc::now().to_rfc3339();
        let fresh = derive_profile("php", None, None, None, ProbeTier::T0, fresh_at);
        let stored = store_profile(
            &state,
            "shell-fresh",
            "http://target.example/x.php",
            fresh,
            3600,
        )
        .unwrap();
        let pass = begin(
            &state,
            gate_with_shell("fs.write", "shell-fresh", json!({"path": "/tmp/b"})),
        )
        .expect("新鲜画像应放行");
        assert_eq!(pass.decision, "ALLOW");
        pass.commit(&state);
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        let pending = entries
            .iter()
            .find(|entry| {
                entry.op == "fs.write"
                    && entry.phase == "PENDING"
                    && entry.target_instance_id == "shell-fresh"
            })
            .expect("应有 fs.write PENDING 记录");
        assert_eq!(pending.defense_profile_hash, stored.profile_hash);
        let refresh = entries
            .iter()
            .find(|entry| {
                entry.op == "profile.refresh" && entry.target_instance_id == "shell-fresh"
            })
            .expect("画像刷新应写账本");
        assert_eq!(refresh.defense_profile_hash, stored.profile_hash);
        assert!(crate::ledger::verify(&database).unwrap().ok);
    }

    #[test]
    fn unknown_profile_requires_approval() {
        let state = crate::test_app_state();
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-unknown", json!({"path": "/tmp/a"})),
        )
        .expect_err("未知画像应保守升级为 HITL");
        assert!(error.contains("DEFENSE_PROFILE_UNKNOWN"), "{error}");
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        assert!(entries.iter().any(|entry| entry.phase == "HITL_REQUIRED"));
    }

    #[test]
    fn rasp_profile_locks_os_exec_but_allows_file_ops() {
        let state = crate::test_app_state();
        let probe = fixture_probe(&["snuffleupagus"], "", &[]);
        let profile = derive_profile(
            "php",
            Some(&probe),
            None,
            None,
            ProbeTier::T0,
            Utc::now().to_rfc3339(),
        );
        store_profile(
            &state,
            "shell-rasp",
            "http://target.example/x.php",
            profile,
            3600,
        )
        .unwrap();
        let error = begin(
            &state,
            gate_with_shell("os.exec", "shell-rasp", json!({"command": "id"})),
        )
        .expect_err("RASP 画像应锁死 os.exec");
        assert!(error.contains("RASP_EXEC_LOCKED"), "{error}");
        assert!(error.contains("fs.read"), "拒绝信封应给安全替代：{error}");

        let pass = begin(
            &state,
            gate_with_shell("fs.write", "shell-rasp", json!({"path": "/tmp/c"})),
        )
        .expect("文件写不受 exec 锁影响");
        pass.commit(&state);
    }

    #[test]
    fn readonly_root_profile_locks_fs_writes() {
        let state = crate::test_app_state();
        let t1 = T1Snapshot {
            mountinfo: Some("100 1 8:1 / / ro,relatime - ext4 /dev/sda1 rw\n".into()),
            ..T1Snapshot::default()
        };
        let profile = derive_profile(
            "php",
            None,
            Some(&t1),
            None,
            ProbeTier::T1,
            Utc::now().to_rfc3339(),
        );
        store_profile(
            &state,
            "shell-ro",
            "http://target.example/x.php",
            profile,
            3600,
        )
        .unwrap();
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-ro", json!({"path": "/tmp/d"})),
        )
        .expect_err("只读根应锁磁盘写");
        assert!(error.contains("FS_WRITE_LOCKED"), "{error}");
    }

    #[test]
    fn unknown_defense_escalates_to_hitl() {
        let state = crate::test_app_state();
        let t1 = T1Snapshot {
            environ: Some("LD_PRELOAD=/opt/vendor/libguard.so".into()),
            ..T1Snapshot::default()
        };
        let profile = derive_profile(
            "php",
            None,
            Some(&t1),
            None,
            ProbeTier::T1,
            Utc::now().to_rfc3339(),
        );
        store_profile(
            &state,
            "shell-unk",
            "http://target.example/x.php",
            profile,
            3600,
        )
        .unwrap();
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-unk", json!({"path": "/tmp/e"})),
        )
        .expect_err("未知防御应升级为 HITL");
        assert!(error.contains("UNKNOWN_DEFENSE_DETECTED"), "{error}");
    }

    struct FixtureSource {
        files: std::collections::HashMap<String, String>,
        dirs: std::collections::HashMap<String, Vec<String>>,
    }

    impl TargetTextSource for FixtureSource {
        fn read_text(&mut self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }

        fn list_dir(&mut self, path: &str) -> Vec<String> {
            self.dirs.get(path).cloned().unwrap_or_default()
        }
    }

    #[test]
    fn collect_t1_reads_proc_self_views_through_text_source() {
        let mut source = FixtureSource {
            files: [
                ("/proc/self/maps", "/usr/lib/libopenrasp.so"),
                ("/proc/self/status", "Seccomp:\t2\n"),
                ("/proc/self/cgroup", "0::/docker/abc"),
                ("/proc/self/mountinfo", "1 0 8:1 / / ro - ext4 /dev/sda1 rw"),
                ("/proc/self/environ", "LD_PRELOAD=/opt/x/libfoo.so"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            dirs: std::collections::HashMap::new(),
        };
        let snapshot = collect_t1(&mut source);
        assert!(snapshot.maps.unwrap().contains("openrasp"));
        assert!(snapshot.status.unwrap().contains("Seccomp"));
        assert!(snapshot.cgroup.unwrap().contains("docker"));
        assert!(snapshot.mountinfo.unwrap().contains(" ro "));
        assert!(snapshot.environ.unwrap().contains("LD_PRELOAD"));
    }

    #[test]
    fn collect_t2_enumerates_only_numeric_proc_entries() {
        let mut source = FixtureSource {
            files: [
                ("/proc/10/comm", "falcon-sensor\n"),
                ("/proc/2/comm", "kthreadd\n"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            dirs: [(
                "/proc".to_string(),
                vec!["self".into(), "net".into(), "10".into(), "2".into()],
            )]
            .into_iter()
            .collect(),
        };
        let snapshot = collect_t2(&mut source);
        assert_eq!(snapshot.process_names.len(), 2);
        let profile = derive_profile(
            "php",
            None,
            None,
            Some(&snapshot),
            ProbeTier::T2,
            Utc::now().to_rfc3339(),
        );
        assert!(profile.defenses.edr_detected);
    }

    #[test]
    fn status_anomaly_marks_profile_stale_and_tightens_gate() {
        let state = crate::test_app_state();
        let profile = derive_profile(
            "php",
            None,
            None,
            None,
            ProbeTier::T0,
            Utc::now().to_rfc3339(),
        );
        let stored = store_profile(
            &state,
            "shell-anomaly",
            "http://target.example/x.php",
            profile,
            3600,
        )
        .unwrap();
        assert!(
            context_for(&state, Some("shell-anomaly")).fresh,
            "初始画像应新鲜"
        );
        assert!(
            mark_anomaly(&state, "shell-anomaly", 403).unwrap(),
            "应把画像置为过期"
        );
        assert!(
            !context_for(&state, Some("shell-anomaly")).fresh,
            "异常后画像应变旧"
        );
        let error = begin(
            &state,
            gate_with_shell("fs.write", "shell-anomaly", json!({"path": "/tmp/f"})),
        )
        .expect_err("异常后应收紧为 HITL");
        assert!(error.contains("DEFENSE_PROFILE_EXPIRED"), "{error}");
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        let anomaly = entries
            .iter()
            .find(|entry| entry.op == "profile.anomaly")
            .expect("异常应入账");
        assert_eq!(anomaly.defense_profile_hash, stored.profile_hash);
        assert_eq!(anomaly.reason_code, "ANOMALY_REQUIRES_REPROBE");
        assert!(crate::ledger::verify(&database).unwrap().ok);
    }

    #[test]
    fn probe_module_never_spawns_subprocesses() {
        let source = include_str!("mod.rs");
        for forbidden in [
            concat!("Command", "::new"),
            concat!("std::process", "::Command"),
            concat!("execute_", "command("),
        ] {
            assert!(
                !source.contains(forbidden),
                "探针模块不应出现子进程调用：{forbidden}"
            );
        }
    }
}
