//! P1 确定性 OPSEC 策略网关。
//!
//! 所有高危执行路径（GUI 命令、MCP 工具、Playbook、CLI）在动作前先过这里：
//! 1. 操作必须在 [`KNOWN_OPS`] 注册（未注册一律拒绝，Fail-Closed）；
//! 2. 参数先做规范化（[`normalize`]），算 canonical 摘要；
//! 3. 按 `priority` 从高到低匹配受限声明式规则，无匹配走 `default_action`；
//! 4. `DENY` 直接拒绝；`HITL_REQUIRE` 必须消费一枚绑定
//!    `(op, target, params_digest)` 的一次性审批票据；
//! 5. 放行前写账本 `PENDING`（意图先行），执行后由 [`GatePass`] 追加终态。
//!
//! 规则不图灵完备：只有前缀 / 精确匹配 / CIDR / SQL 读写的固定谓词，
//! 求值有界、每条裁决都能定位到唯一 `policy_id`。

pub mod normalize;

use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::ledger::LedgerDraft;
use crate::profile::ProfileContext;

pub use normalize::{NormalizedFacts, normalize_request, sha256_hex, sha256_hex_bytes};

/// 内置默认策略包（随二进制编译）。
pub const DEFAULT_BUNDLE_YAML: &str = include_str!("default.yaml");

/// 审批票据有效期（与 MCP 执行级确认一致）。
pub const APPROVAL_TTL: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------
// 调用方与操作元数据
// ---------------------------------------------------------------------------

/// 调用方身份（写入账本 `actor`，也可参与规则条件）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Caller {
    Human,
    Mcp,
    Playbook,
    Cli,
}

impl Caller {
    pub fn as_str(self) -> &'static str {
        match self {
            Caller::Human => "human",
            Caller::Mcp => "mcp",
            Caller::Playbook => "playbook",
            Caller::Cli => "cli",
        }
    }
}

/// 风险级别（L1 只读低噪 / L2 状态变更 / L3 高危）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskTier {
    L1,
    L2,
    L3,
}

/// 副作用分类（与文档 6 的元属性对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffect {
    ReadOnly,
    DiskWrite,
    MemoryMutate,
    NetworkEgress,
    ProcessSpawn,
}

/// 操作原语登记表（未登记的操作 fail-closed）。
#[derive(Debug, Clone, Copy)]
pub struct OpSpec {
    pub name: &'static str,
    pub tier: RiskTier,
    pub side_effect: SideEffect,
}

pub const KNOWN_OPS: &[OpSpec] = &[
    OpSpec {
        name: "fs.read",
        tier: RiskTier::L1,
        side_effect: SideEffect::ReadOnly,
    },
    OpSpec {
        name: "fs.list",
        tier: RiskTier::L1,
        side_effect: SideEffect::ReadOnly,
    },
    OpSpec {
        name: "fs.write",
        tier: RiskTier::L3,
        side_effect: SideEffect::DiskWrite,
    },
    OpSpec {
        name: "fs.delete",
        tier: RiskTier::L3,
        side_effect: SideEffect::DiskWrite,
    },
    OpSpec {
        name: "fs.rename",
        tier: RiskTier::L3,
        side_effect: SideEffect::DiskWrite,
    },
    OpSpec {
        name: "fs.mkdir",
        tier: RiskTier::L3,
        side_effect: SideEffect::DiskWrite,
    },
    OpSpec {
        name: "fs.touch",
        tier: RiskTier::L3,
        side_effect: SideEffect::DiskWrite,
    },
    OpSpec {
        name: "os.exec",
        tier: RiskTier::L3,
        side_effect: SideEffect::ProcessSpawn,
    },
    OpSpec {
        name: "db.query",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "net.http_req",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.open",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.forward",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.carrier_rebind",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.mesh_relay",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.socks_start",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.c2_relay_start",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.c2_mailbox_put",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.c2_mailbox_get",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "tunnel.c2_mailbox_clear",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "memshell.exec",
        tier: RiskTier::L3,
        side_effect: SideEffect::ProcessSpawn,
    },
    OpSpec {
        name: "memshell.inject",
        tier: RiskTier::L2,
        side_effect: SideEffect::MemoryMutate,
    },
    OpSpec {
        name: "memshell.uninject",
        tier: RiskTier::L2,
        side_effect: SideEffect::MemoryMutate,
    },
    OpSpec {
        name: "plugin.run",
        tier: RiskTier::L3,
        side_effect: SideEffect::ProcessSpawn,
    },
    OpSpec {
        name: "playbook.run",
        tier: RiskTier::L2,
        side_effect: SideEffect::ProcessSpawn,
    },
    OpSpec {
        name: "tunnel.close",
        tier: RiskTier::L1,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "net.probe",
        tier: RiskTier::L2,
        side_effect: SideEffect::NetworkEgress,
    },
    OpSpec {
        name: "profile.collect.t1",
        tier: RiskTier::L1,
        side_effect: SideEffect::ReadOnly,
    },
    OpSpec {
        name: "profile.collect.t2",
        tier: RiskTier::L2,
        side_effect: SideEffect::ReadOnly,
    },
    OpSpec {
        name: "profile.refresh",
        tier: RiskTier::L1,
        side_effect: SideEffect::ReadOnly,
    },
];

pub fn op_spec(op: &str) -> Option<OpSpec> {
    KNOWN_OPS.iter().copied().find(|spec| spec.name == op)
}

// ---------------------------------------------------------------------------
// 裁决
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Clamp,
    HitlRequire,
    HitlApproved,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Clamp => "CLAMP",
            Decision::HitlRequire => "HITL_REQUIRE",
            Decision::HitlApproved => "HITL_APPROVED",
            Decision::Deny => "DENY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CircuitState {
    #[default]
    Normal,
    Degraded,
    Frozen,
}

/// 对拒绝 / 待审批 / 放行裁决的结构化信封。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDecision {
    pub decision: Decision,
    pub policy_id: String,
    pub policy_bundle: String,
    pub reason_code: String,
    pub risk_tier: Option<RiskTier>,
    pub circuit_state: CircuitState,
    pub retryable: bool,
    pub cooldown_sec: u64,
    pub requires_human: bool,
    pub safe_alternatives: Vec<String>,
    pub message: String,
}

impl PolicyDecision {
    /// 供命令层 / MCP 返回的字符串信封（可被 Agent 解析）。
    pub fn envelope_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.message.clone())
    }
}

// ---------------------------------------------------------------------------
// 策略包定义（受限声明式规则）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct PolicyBundle {
    bundle: String,
    #[serde(default = "default_version")]
    version: u32,
    default_action: Decision,
    #[serde(default)]
    default_reason: Option<String>,
    #[serde(default)]
    noise: NoiseConfig,
    #[serde(default)]
    rules: Vec<PolicyRule>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
struct NoiseConfig {
    #[serde(default = "default_window_secs")]
    window_secs: u64,
    #[serde(default = "default_per_target_limit")]
    per_target_limit: u32,
    #[serde(default = "default_weight_l1")]
    weight_l1: u32,
    #[serde(default = "default_weight_l2")]
    weight_l2: u32,
    #[serde(default = "default_weight_l3")]
    weight_l3: u32,
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            window_secs: default_window_secs(),
            per_target_limit: default_per_target_limit(),
            weight_l1: default_weight_l1(),
            weight_l2: default_weight_l2(),
            weight_l3: default_weight_l3(),
        }
    }
}

fn default_window_secs() -> u64 {
    60
}
fn default_per_target_limit() -> u32 {
    5000
}
fn default_weight_l1() -> u32 {
    1
}
fn default_weight_l2() -> u32 {
    5
}
fn default_weight_l3() -> u32 {
    20
}

impl NoiseConfig {
    fn weight(&self, tier: RiskTier) -> u32 {
        match tier {
            RiskTier::L1 => self.weight_l1,
            RiskTier::L2 => self.weight_l2,
            RiskTier::L3 => self.weight_l3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyRule {
    id: String,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    when: RuleWhen,
    action: Decision,
    #[serde(default)]
    risk_tier: Option<RiskTier>,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    safe_alternatives: Vec<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RuleWhen {
    #[serde(default, alias = "ops")]
    op: Option<OneOrMany>,
    #[serde(default)]
    caller: Option<Vec<Caller>>,
    #[serde(default)]
    any_path_prefix: Option<Vec<String>>,
    #[serde(default)]
    sql_write: Option<bool>,
    #[serde(default)]
    any_target_host: Option<Vec<String>>,
    #[serde(default)]
    any_target_cidr: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn matches(&self, op: &str) -> bool {
        let hit = |pattern: &str| {
            if let Some(prefix) = pattern.strip_suffix('*') {
                op.starts_with(prefix)
            } else {
                op == pattern
            }
        };
        match self {
            OneOrMany::One(pattern) => hit(pattern),
            OneOrMany::Many(patterns) => patterns.iter().any(|pattern| hit(pattern)),
        }
    }
}

// ---------------------------------------------------------------------------
// 审批票据
// ---------------------------------------------------------------------------

/// 待审批 / 已处理票据的对外视图。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyApproval {
    pub id: String,
    pub op: String,
    pub target: String,
    pub summary: String,
    pub params_digest: String,
    /// 发起时间（Unix 秒）
    pub requested_at: u64,
}

struct PendingApproval {
    op: String,
    target: String,
    params_digest: String,
    summary: String,
    requested_at: Instant,
}

#[derive(Default)]
struct Approvals {
    pending: HashMap<String, PendingApproval>,
    approved: HashMap<String, Instant>,
}

fn approval_key(op: &str, target: &str, params_digest: &str) -> String {
    format!("{op}\u{1f}{target}\u{1f}{params_digest}")
}

fn prune_approvals(approvals: &mut Approvals) {
    let now = Instant::now();
    approvals
        .pending
        .retain(|_, pending| now.duration_since(pending.requested_at) < APPROVAL_TTL);
    approvals
        .approved
        .retain(|_, approved_at| now.duration_since(*approved_at) < APPROVAL_TTL);
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 引擎
// ---------------------------------------------------------------------------

#[derive(Default)]
struct EngineState {
    approvals: Approvals,
    noise: HashMap<String, VecDeque<(Instant, u32)>>,
    circuit: CircuitState,
}

/// 策略引擎（`AppState` 内常驻）。
pub struct PolicyEngine {
    bundle: PolicyBundle,
    state: Mutex<EngineState>,
}

impl PolicyEngine {
    /// 从内置默认包构造（包内容编译期固定，解析失败即 bug）。
    pub fn new() -> Self {
        Self::from_yaml(DEFAULT_BUNDLE_YAML).expect("内置策略包解析失败")
    }

    /// 从 YAML 构造（测试与后续自定义包用）。
    pub fn from_yaml(yaml: &str) -> Result<Self, String> {
        let bundle: PolicyBundle =
            serde_yaml::from_str(yaml).map_err(|error| format!("策略包 YAML 解析失败：{error}"))?;
        let mut ids = std::collections::HashSet::new();
        for rule in &bundle.rules {
            if !ids.insert(rule.id.clone()) {
                return Err(format!("策略规则 id 重复：{}", rule.id));
            }
        }
        Ok(Self {
            bundle,
            state: Mutex::new(EngineState::default()),
        })
    }

    pub fn bundle_name(&self) -> &str {
        &self.bundle.bundle
    }

    pub fn version(&self) -> u32 {
        self.bundle.version
    }

    pub fn circuit_state(&self) -> CircuitState {
        self.state
            .lock()
            .map(|guard| guard.circuit)
            .unwrap_or(CircuitState::Normal)
    }

    /// 设置熔断状态（三态：NORMAL / DEGRADED / FROZEN）。
    pub fn set_circuit(&self, circuit: CircuitState) {
        if let Ok(mut guard) = self.state.lock() {
            guard.circuit = circuit;
        }
    }

    // ---- 规则求值 ----

    fn make_decision(
        &self,
        decision: Decision,
        policy_id: &str,
        reason_code: &str,
        safe_alternatives: Vec<String>,
        message: String,
        circuit: CircuitState,
    ) -> PolicyDecision {
        let requires_human = matches!(decision, Decision::HitlRequire | Decision::HitlApproved);
        PolicyDecision {
            decision,
            policy_id: policy_id.to_string(),
            policy_bundle: self.bundle.bundle.clone(),
            reason_code: reason_code.to_string(),
            risk_tier: None,
            circuit_state: circuit,
            retryable: requires_human,
            cooldown_sec: 0,
            requires_human,
            safe_alternatives,
            message,
        }
    }

    /// 纯规则求值（不消费审批、不记账；不带画像上下文，供测试与无画像场景用）。
    pub fn evaluate(&self, req: &GateRequest, facts: &NormalizedFacts) -> PolicyDecision {
        self.evaluate_with_profile(req, facts, &ProfileContext::not_applicable())
    }

    /// 携带防御画像求值：欺骗分冻结 → 熔断 → 画像新鲜度/硬锁 → 降级 → 规则 → 噪声。
    pub fn evaluate_with_profile(
        &self,
        req: &GateRequest,
        facts: &NormalizedFacts,
        profile: &ProfileContext,
    ) -> PolicyDecision {
        let circuit = self.circuit_state();
        let Some(spec) = op_spec(&req.op) else {
            return self.make_decision(
                Decision::Deny,
                "unregistered_operation",
                "UNREGISTERED_OPERATION",
                Vec::new(),
                format!(
                    "未注册的操作原语 {}：策略网关默认拒绝（Fail-Closed）",
                    req.op
                ),
                circuit,
            );
        };
        if profile.deception_score >= crate::profile::DECEPTION_FREEZE_THRESHOLD {
            self.set_circuit(CircuitState::Frozen);
            return self.make_decision(
                Decision::Deny,
                "profile_deception_freeze",
                "SUSPECTED_HONEYPOT_OR_IPI",
                vec!["profile.collect.t1".to_string()],
                "目标防御画像欺骗分过高：疑似蜜罐或反控环境，已触发全局冻结".to_string(),
                CircuitState::Frozen,
            );
        }
        if circuit == CircuitState::Frozen {
            return self.make_decision(
                Decision::Deny,
                "circuit_frozen",
                "CIRCUIT_FROZEN",
                Vec::new(),
                "策略网关处于全局冻结（Kill-Switch）状态，拒绝一切操作".to_string(),
                circuit,
            );
        }
        // 画像驱动的硬锁与新鲜度约束（画像收集类操作本身不要求已有画像）。
        if profile.applicable && spec.tier >= RiskTier::L2 {
            if !profile.fresh {
                let (policy_id, reason, message) = if profile.profile_hash.is_empty() {
                    (
                        "profile_unknown",
                        "DEFENSE_PROFILE_UNKNOWN",
                        "目标防御画像缺失：请先刷新画像（profile_probe T0）或人工审批后继续",
                    )
                } else {
                    (
                        "profile_expired",
                        "DEFENSE_PROFILE_EXPIRED",
                        "目标防御画像已过期（TTL 到期）：请刷新画像或人工审批后继续",
                    )
                };
                return self.make_decision(
                    Decision::HitlRequire,
                    policy_id,
                    reason,
                    vec!["profile.collect.t1".to_string()],
                    message.to_string(),
                    circuit,
                );
            }
            match req.op.as_str() {
                "os.exec" | "memshell.exec" if profile.exec_locked => {
                    return self.make_decision(
                        Decision::Deny,
                        "profile_rasp_exec_lock",
                        "RASP_EXEC_LOCKED",
                        vec![
                            "fs.read".to_string(),
                            "fs.grep".to_string(),
                            "db.query".to_string(),
                        ],
                        "防御画像显示命令执行被 RASP / disable_functions 锁定：改用原生原语"
                            .to_string(),
                        circuit,
                    );
                }
                "fs.write" | "fs.delete" | "fs.rename" | "fs.mkdir" | "fs.touch"
                    if profile.fs_write_locked =>
                {
                    return self.make_decision(
                        Decision::Deny,
                        "profile_fs_write_lock",
                        "FS_WRITE_LOCKED",
                        vec!["fs.read".to_string(), "fs.list".to_string()],
                        "防御画像显示根文件系统只读或写入被监控：禁止磁盘写原语".to_string(),
                        circuit,
                    );
                }
                _ => {}
            }
            if profile.unknown_defense_detected {
                return self.make_decision(
                    Decision::HitlRequire,
                    "profile_unknown_defense",
                    "UNKNOWN_DEFENSE_DETECTED",
                    vec!["profile.collect.t1".to_string()],
                    "目标检测到无法归类的防御迹象：保守升级为人工审批".to_string(),
                    circuit,
                );
            }
        }
        if circuit == CircuitState::Degraded
            && spec.tier >= RiskTier::L2
            && req.caller != Caller::Human
        {
            return self.make_decision(
                Decision::HitlRequire,
                "circuit_degraded",
                "CIRCUIT_DEGRADED",
                Vec::new(),
                "策略网关处于降级态：自动化调用需人工审批".to_string(),
                circuit,
            );
        }

        let mut rules: Vec<&PolicyRule> = self.bundle.rules.iter().collect();
        rules.sort_by_key(|rule| Reverse(rule.priority));
        for rule in rules {
            if !rule_matches(rule, req, facts) {
                continue;
            }
            let reason = rule
                .reason_code
                .clone()
                .unwrap_or_else(|| format!("RULE_{}", rule.id.to_uppercase()));
            let message = rule
                .message
                .clone()
                .unwrap_or_else(|| format!("策略规则 {} 命中：{}", rule.id, req.op));
            let decision = rule.action;
            if matches!(decision, Decision::Allow | Decision::Clamp)
                && self.noise_exceeded(&req.target, spec.tier)
            {
                return self.make_decision(
                    Decision::HitlRequire,
                    "noise_budget",
                    "NOISE_BUDGET_EXCEEDED",
                    Vec::new(),
                    "目标噪声预算已耗尽：需要人工审批后继续".to_string(),
                    circuit,
                );
            }
            let mut resolved = self.make_decision(
                decision,
                &rule.id,
                &reason,
                rule.safe_alternatives.clone(),
                message,
                circuit,
            );
            resolved.risk_tier = rule.risk_tier.or(Some(spec.tier));
            return resolved;
        }

        if matches!(
            self.bundle.default_action,
            Decision::Allow | Decision::Clamp
        ) && self.noise_exceeded(&req.target, spec.tier)
        {
            return self.make_decision(
                Decision::HitlRequire,
                "noise_budget",
                "NOISE_BUDGET_EXCEEDED",
                Vec::new(),
                "目标噪声预算已耗尽：需要人工审批后继续".to_string(),
                circuit,
            );
        }
        let reason = self
            .bundle
            .default_reason
            .clone()
            .unwrap_or_else(|| "DEFAULT_ALLOW".to_string());
        let mut decision = self.make_decision(
            self.bundle.default_action,
            "default",
            &reason,
            Vec::new(),
            format!("默认策略放行：{}", req.op),
            circuit,
        );
        decision.risk_tier = Some(spec.tier);
        decision
    }

    fn noise_exceeded(&self, target: &str, tier: RiskTier) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        prune_noise(&mut guard.noise, self.bundle.noise.window_secs);
        let weight = self.bundle.noise.weight(tier);
        let used: u32 = guard
            .noise
            .get(target)
            .map(|queue| queue.iter().map(|(_, cost)| *cost).sum())
            .unwrap_or(0);
        used.saturating_add(weight) > self.bundle.noise.per_target_limit
    }

    fn charge_noise(&self, target: &str, tier: RiskTier) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        prune_noise(&mut guard.noise, self.bundle.noise.window_secs);
        let weight = self.bundle.noise.weight(tier);
        guard
            .noise
            .entry(target.to_string())
            .or_default()
            .push_back((Instant::now(), weight));
    }

    // ---- 审批队列（GUI / MCP / Playbook 共用） ----

    pub fn request_approval(
        &self,
        op: &str,
        target: &str,
        params_digest: &str,
        summary: &str,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        if let Ok(mut guard) = self.state.lock() {
            prune_approvals(&mut guard.approvals);
            guard.approvals.pending.insert(
                id.clone(),
                PendingApproval {
                    op: op.to_string(),
                    target: target.to_string(),
                    params_digest: params_digest.to_string(),
                    summary: summary.to_string(),
                    requested_at: Instant::now(),
                },
            );
        }
        id
    }

    pub fn pending_approvals(&self) -> Vec<PolicyApproval> {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(_) => return Vec::new(),
        };
        prune_approvals(&mut guard.approvals);
        let mut out: Vec<PolicyApproval> = guard
            .approvals
            .pending
            .iter()
            .map(|(id, pending)| PolicyApproval {
                id: id.clone(),
                op: pending.op.clone(),
                target: pending.target.clone(),
                summary: pending.summary.clone(),
                params_digest: pending.params_digest.clone(),
                requested_at: now_unix().saturating_sub(pending.requested_at.elapsed().as_secs()),
            })
            .collect();
        out.sort_by_key(|item| item.requested_at);
        out
    }

    pub fn resolve_approval(
        &self,
        id: &str,
        approve: bool,
    ) -> Result<(PolicyApproval, bool), String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "审批队列锁异常".to_string())?;
        prune_approvals(&mut guard.approvals);
        let pending = guard
            .approvals
            .pending
            .remove(id)
            .ok_or_else(|| "待确认请求不存在或已超时，请重新发起".to_string())?;
        if approve {
            guard.approvals.approved.insert(
                approval_key(&pending.op, &pending.target, &pending.params_digest),
                Instant::now(),
            );
        }
        let record = PolicyApproval {
            id: id.to_string(),
            op: pending.op,
            target: pending.target,
            summary: pending.summary,
            params_digest: pending.params_digest,
            requested_at: now_unix().saturating_sub(pending.requested_at.elapsed().as_secs()),
        };
        Ok((record, approve))
    }

    /// 消费一次批准（一次性，且绑定 op + target + 规范化参数摘要）。
    pub fn consume_approval(&self, op: &str, target: &str, params_digest: &str) -> bool {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(_) => return false,
        };
        prune_approvals(&mut guard.approvals);
        guard
            .approvals
            .approved
            .remove(&approval_key(op, target, params_digest))
            .is_some()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn prune_noise(noise: &mut HashMap<String, VecDeque<(Instant, u32)>>, window_secs: u64) {
    let now = Instant::now();
    for queue in noise.values_mut() {
        while let Some((at, _)) = queue.front() {
            if now.duration_since(*at) >= Duration::from_secs(window_secs.max(1)) {
                queue.pop_front();
            } else {
                break;
            }
        }
    }
}

fn rule_matches(rule: &PolicyRule, req: &GateRequest, facts: &NormalizedFacts) -> bool {
    let when = &rule.when;
    if let Some(ops) = &when.op
        && !ops.matches(&req.op)
    {
        return false;
    }
    if let Some(callers) = &when.caller
        && !callers.contains(&req.caller)
    {
        return false;
    }
    if let Some(prefixes) = &when.any_path_prefix {
        let hit = facts.paths.iter().any(|path| {
            prefixes
                .iter()
                .any(|prefix| path.starts_with(&prefix.to_ascii_lowercase()))
        });
        if !hit {
            return false;
        }
    }
    if let Some(expect_write) = when.sql_write
        && facts.sql_write != Some(expect_write)
    {
        return false;
    }
    // 主机名列表与 CIDR 列表是「目标属于其一」的或关系。
    if when.any_target_host.is_some() || when.any_target_cidr.is_some() {
        let hosts: Vec<&str> = if facts.target_hosts.is_empty() {
            facts.target_host.as_deref().into_iter().collect()
        } else {
            facts.target_hosts.iter().map(String::as_str).collect()
        };
        let host_hit = when
            .any_target_host
            .as_ref()
            .map(|want| {
                want.iter()
                    .any(|item| hosts.iter().any(|host| item.eq_ignore_ascii_case(host)))
            })
            .unwrap_or(false);
        let cidr_hit = when
            .any_target_cidr
            .as_ref()
            .map(|cidrs| {
                hosts
                    .iter()
                    .any(|host| normalize::host_in_cidrs(host, cidrs))
            })
            .unwrap_or(false);
        if !host_hit && !cidr_hit {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 请求与放行票据
// ---------------------------------------------------------------------------

/// 一次受控操作的请求。
#[derive(Debug, Clone)]
pub struct GateRequest {
    pub op: String,
    pub caller: Caller,
    pub shell_id: Option<String>,
    pub workspace_id: Option<String>,
    /// 目标标识：通常是 Shell endpoint（也用于云元数据主机规则）。
    pub target: String,
    pub params: serde_json::Value,
}

impl GateRequest {
    pub fn new(op: &str, caller: Caller, params: serde_json::Value) -> Self {
        Self {
            op: op.to_string(),
            caller,
            shell_id: None,
            workspace_id: None,
            target: String::new(),
            params,
        }
    }

    pub fn session(mut self, shell_id: &str, workspace_id: &str, endpoint: &str) -> Self {
        self.shell_id = Some(shell_id.to_string());
        self.workspace_id = Some(workspace_id.to_string());
        self.target = endpoint.to_string();
        self
    }

    pub fn target(mut self, target: &str) -> Self {
        self.target = target.to_string();
        self
    }
}

/// 放行后返回的票据：记账终态时必须带上同一组标识。
#[derive(Debug, Clone)]
pub struct GatePass {
    pub op_id: String,
    pub trace_id: String,
    pub op: String,
    pub actor: String,
    pub target_instance_id: String,
    pub params_digest: String,
    pub policy_bundle: String,
    pub policy_id: String,
    pub decision: String,
    pub reason_code: String,
    pub profile_hash: String,
}

impl GatePass {
    fn terminal(&self, state: &AppState, phase: &str, detail: &str) {
        let draft = LedgerDraft {
            engagement_id: "local".to_string(),
            trace_id: self.trace_id.clone(),
            op_id: self.op_id.clone(),
            actor: self.actor.clone(),
            target_instance_id: self.target_instance_id.clone(),
            op: self.op.clone(),
            params_digest: self.params_digest.clone(),
            policy_bundle: self.policy_bundle.clone(),
            policy_id: self.policy_id.clone(),
            decision: self.decision.clone(),
            reason_code: self.reason_code.clone(),
            phase: phase.to_string(),
            detail: truncate_chars(detail, 400),
            artifacts: "{}".to_string(),
            compensation: "{}".to_string(),
            defense_profile_hash: self.profile_hash.clone(),
        };
        let _ = crate::ledger::append(state, &draft);
    }

    /// 执行成功。
    pub fn commit(&self, state: &AppState) {
        self.terminal(state, "COMMITTED", "");
    }

    /// 执行失败（含远端报错 / 本地校验失败）。
    pub fn fail(&self, state: &AppState, detail: &str) {
        self.terminal(state, "FAILED", detail);
    }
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

/// 账本 / 审批队列里的短描述：只给操作名、目标、路径提示与参数摘要前缀，
/// **不落参数原文**（可能含命令、SQL 或凭据）。
fn summarize(req: &GateRequest, facts: &NormalizedFacts) -> String {
    let target = if req.target.is_empty() {
        "-"
    } else {
        &req.target
    };
    let digest: String = facts.params_digest.chars().take(16).collect();
    match facts.paths.first() {
        Some(path) => truncate_chars(
            &format!("{} @ {} path={} (sha256:{})", req.op, target, path, digest),
            240,
        ),
        None => truncate_chars(&format!("{} @ {} (sha256:{})", req.op, target, digest), 240),
    }
}

fn decision_draft(
    req: &GateRequest,
    facts: &NormalizedFacts,
    decision: &PolicyDecision,
    phase: &str,
    detail: &str,
    profile_hash: &str,
) -> LedgerDraft {
    LedgerDraft {
        engagement_id: "local".to_string(),
        trace_id: uuid::Uuid::new_v4().simple().to_string(),
        op_id: uuid::Uuid::new_v4().simple().to_string(),
        actor: req.caller.as_str().to_string(),
        target_instance_id: req
            .shell_id
            .clone()
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| {
                if req.target.is_empty() {
                    "local".to_string()
                } else {
                    req.target.clone()
                }
            }),
        op: req.op.clone(),
        params_digest: facts.params_digest.clone(),
        policy_bundle: decision.policy_bundle.clone(),
        policy_id: decision.policy_id.clone(),
        decision: decision.decision.as_str().to_string(),
        reason_code: decision.reason_code.clone(),
        phase: phase.to_string(),
        detail: truncate_chars(detail, 400),
        artifacts: "{}".to_string(),
        compensation: "{}".to_string(),
        defense_profile_hash: profile_hash.to_string(),
    }
}

fn record_decision(
    state: &AppState,
    req: &GateRequest,
    facts: &NormalizedFacts,
    decision: &PolicyDecision,
    phase: &str,
    detail: &str,
    profile_hash: &str,
) {
    let draft = decision_draft(req, facts, decision, phase, detail, profile_hash);
    let _ = crate::ledger::append(state, &draft);
}

/// 进入受控操作：求值 → 审批 → 写 `PENDING` 账本，返回放行票据。
///
/// 必须在**未持有数据库锁**时调用。
pub fn begin(state: &AppState, req: GateRequest) -> Result<GatePass, String> {
    let engine = &state.policy;
    let facts = normalize_request(&req.params);
    let profile_ctx = if req.op.starts_with("profile.") {
        ProfileContext::not_applicable()
    } else {
        crate::profile::context_for(state, req.shell_id.as_deref())
    };
    let mut decision = engine.evaluate_with_profile(&req, &facts, &profile_ctx);
    let profile_hash = profile_ctx.profile_hash.clone();

    match decision.decision {
        Decision::Deny => {
            let detail = format!("{}（{}）", decision.message, decision.reason_code);
            record_decision(
                state,
                &req,
                &facts,
                &decision,
                "DENIED",
                &detail,
                &profile_hash,
            );
            return Err(decision.envelope_json());
        }
        Decision::HitlRequire => {
            if engine.consume_approval(&req.op, &req.target, &facts.params_digest) {
                decision.decision = Decision::HitlApproved;
                decision.requires_human = true;
            } else {
                let summary = summarize(&req, &facts);
                let approval_id =
                    engine.request_approval(&req.op, &req.target, &facts.params_digest, &summary);
                let detail = format!("待审批 id={approval_id}；{}", decision.reason_code);
                record_decision(
                    state,
                    &req,
                    &facts,
                    &decision,
                    "HITL_REQUIRED",
                    &detail,
                    &profile_hash,
                );
                let mut returned = decision.clone();
                returned.message = format!("{}（审批 id：{approval_id}）", decision.message);
                return Err(returned.envelope_json());
            }
        }
        Decision::Allow | Decision::Clamp | Decision::HitlApproved => {}
    }

    if let Some(spec) = op_spec(&req.op) {
        engine.charge_noise(&req.target, spec.tier);
    }

    let op_id = uuid::Uuid::new_v4().simple().to_string();
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    let target_instance_id = req
        .shell_id
        .clone()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| {
            if req.target.is_empty() {
                "local".to_string()
            } else {
                req.target.clone()
            }
        });
    let detail = summarize(&req, &facts);
    let draft = LedgerDraft {
        engagement_id: "local".to_string(),
        trace_id: trace_id.clone(),
        op_id: op_id.clone(),
        actor: req.caller.as_str().to_string(),
        target_instance_id: target_instance_id.clone(),
        op: req.op.clone(),
        params_digest: facts.params_digest.clone(),
        policy_bundle: decision.policy_bundle.clone(),
        policy_id: decision.policy_id.clone(),
        decision: decision.decision.as_str().to_string(),
        reason_code: decision.reason_code.clone(),
        phase: "PENDING".to_string(),
        detail,
        artifacts: "{}".to_string(),
        compensation: "{}".to_string(),
        defense_profile_hash: profile_hash.clone(),
    };
    match crate::ledger::append(state, &draft) {
        Ok(_) => Ok(GatePass {
            op_id,
            trace_id,
            op: req.op.clone(),
            actor: req.caller.as_str().to_string(),
            target_instance_id,
            params_digest: facts.params_digest,
            policy_bundle: decision.policy_bundle,
            policy_id: decision.policy_id,
            decision: decision.decision.as_str().to_string(),
            reason_code: decision.reason_code,
            profile_hash,
        }),
        Err(error) => Err(format!(
            "策略账本写入失败，已拒绝执行（Fail-Closed）：{error}"
        )),
    }
}

/// 包裹一次受控执行：放行后执行 `action`，按结果写 `COMMITTED` / `FAILED`。
pub fn run<T>(
    state: &AppState,
    req: GateRequest,
    action: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let pass = begin(state, req)?;
    match action() {
        Ok(value) => {
            pass.commit(state);
            Ok(value)
        }
        Err(error) => {
            pass.fail(state, &error);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::storage::Database;
    use serde_json::json;

    fn app_state() -> AppState {
        crate::test_app_state()
    }

    const TEST_BUNDLE: &str = r#"
bundle: test
version: 3
default_action: ALLOW
default_reason: DEFAULT_ALLOW
rules:
  - id: deny_shadow_write
    priority: 100
    when:
      op: ["fs.write", "fs.delete"]
      any_path_prefix: ["/etc/shadow"]
    action: DENY
    reason_code: SHADOW_BLOCKED
    safe_alternatives: ["fs.read"]
    message: "shadow 禁止写入"
  - id: hitl_ssl_write
    priority: 50
    when:
      op: "fs.*"
      any_path_prefix: ["/etc/ssl"]
    action: HITL_REQUIRE
    reason_code: SSL_APPROVAL
    message: "ssl 写入需审批"
  - id: clamp_db_write
    priority: 40
    when:
      op: "db.query"
      sql_write: true
    action: CLAMP
    reason_code: DB_WRITE_CLAMP
"#;

    #[test]
    fn higher_priority_deny_wins_over_allow() {
        let engine = PolicyEngine::from_yaml(TEST_BUNDLE).unwrap();
        let req = GateRequest::new("fs.write", Caller::Human, json!({"path": "/etc/shadow"}));
        let facts = normalize_request(&req.params);
        let decision = engine.evaluate(&req, &facts);
        assert_eq!(decision.decision, Decision::Deny);
        assert_eq!(decision.policy_id, "deny_shadow_write");
        assert_eq!(decision.reason_code, "SHADOW_BLOCKED");
        assert_eq!(decision.safe_alternatives, vec!["fs.read"]);
    }

    #[test]
    fn normalization_feeds_rule_matching() {
        let engine = PolicyEngine::from_yaml(TEST_BUNDLE).unwrap();
        let req = GateRequest::new(
            "fs.write",
            Caller::Human,
            json!({"path": "/etc/../etc/./%73hadow"}),
        );
        let facts = normalize_request(&req.params);
        let decision = engine.evaluate(&req, &facts);
        assert_eq!(decision.decision, Decision::Deny, "{decision:?}");
    }

    #[test]
    fn sql_write_condition_and_clamp_decision() {
        let engine = PolicyEngine::from_yaml(TEST_BUNDLE).unwrap();
        let req = GateRequest::new(
            "db.query",
            Caller::Human,
            json!({"sql": "DELETE FROM users", "driver": "mysql"}),
        );
        let facts = normalize_request(&req.params);
        let decision = engine.evaluate(&req, &facts);
        assert_eq!(decision.decision, Decision::Clamp);
        assert_eq!(decision.policy_id, "clamp_db_write");
    }

    #[test]
    fn unregistered_operation_is_denied() {
        let engine = PolicyEngine::new();
        let req = GateRequest::new("made.up.op", Caller::Human, json!({}));
        let facts = normalize_request(&req.params);
        let decision = engine.evaluate(&req, &facts);
        assert_eq!(decision.decision, Decision::Deny);
        assert_eq!(decision.reason_code, "UNREGISTERED_OPERATION");
    }

    #[test]
    fn default_bundle_blocks_cloud_metadata() {
        let engine = PolicyEngine::new();
        for (op, params) in [
            (
                "net.http_req",
                json!({"method": "GET", "url": "http://169.254.169.254/latest/meta-data/"}),
            ),
            (
                "tunnel.open",
                json!({"target_host": "metadata.google.internal"}),
            ),
        ] {
            let req = GateRequest::new(op, Caller::Human, params);
            let facts = normalize_request(&req.params);
            let decision = engine.evaluate(&req, &facts);
            assert_eq!(decision.decision, Decision::Deny, "{op}: {decision:?}");
            assert_eq!(decision.reason_code, "CLOUD_METADATA_BLOCKED");
        }
    }

    #[test]
    fn circuit_frozen_denies_and_degraded_restricts_agents() {
        let engine = PolicyEngine::new();
        let req = GateRequest::new("fs.write", Caller::Human, json!({"path": "/tmp/x"}));
        let facts = normalize_request(&req.params);
        engine.set_circuit(CircuitState::Frozen);
        assert_eq!(engine.evaluate(&req, &facts).decision, Decision::Deny);
        engine.set_circuit(CircuitState::Degraded);
        assert_eq!(engine.evaluate(&req, &facts).decision, Decision::Allow);
        let agent_req = GateRequest::new("fs.write", Caller::Mcp, json!({"path": "/tmp/x"}));
        let agent_facts = normalize_request(&agent_req.params);
        assert_eq!(
            engine.evaluate(&agent_req, &agent_facts).decision,
            Decision::HitlRequire
        );
    }

    #[test]
    fn approval_ticket_is_bound_to_params_digest_and_one_shot() {
        let engine = PolicyEngine::new();
        let digest = sha256_hex("canonical-params");
        assert!(!engine.consume_approval("fs.write", "/tmp", &digest));
        let id = engine.request_approval("fs.write", "/tmp", &digest, "write /tmp");
        assert_eq!(engine.pending_approvals().len(), 1);
        let (resolved, approved) = engine.resolve_approval(&id, true).unwrap();
        assert!(approved);
        assert_eq!(resolved.op, "fs.write");
        assert!(engine.pending_approvals().is_empty());
        // 参数不同（摘要不同）不能消费
        assert!(!engine.consume_approval("fs.write", "/tmp", &sha256_hex("other")));
        // 完全一致：只放行一次
        assert!(engine.consume_approval("fs.write", "/tmp", &digest));
        assert!(!engine.consume_approval("fs.write", "/tmp", &digest));
    }

    #[test]
    fn denied_approval_does_not_authorize() {
        let engine = PolicyEngine::new();
        let id = engine.request_approval("os.exec", "cmd", "d", "ls");
        let (_, approved) = engine.resolve_approval(&id, false).unwrap();
        assert!(!approved);
        assert!(!engine.consume_approval("os.exec", "cmd", "d"));
    }

    #[test]
    fn unknown_approval_reports_expired() {
        let engine = PolicyEngine::new();
        let error = engine.resolve_approval("not-a-real-id", true).unwrap_err();
        assert!(error.contains("不存在或已超时"), "{error}");
    }

    #[test]
    fn hitl_flow_requires_approval_then_executes_with_ledger() {
        let state = app_state();
        // 默认包里 /etc/./%73hadow 规范化后命中敏感路径 → HITL_REQUIRE
        let req = GateRequest::new(
            "fs.write",
            Caller::Human,
            json!({"path": "/etc/./%73hadow"}),
        );
        let error = begin(&state, req.clone()).expect_err("首次应要求审批");
        assert!(error.contains("HITL_REQUIRE"), "{error}");
        assert!(error.contains("SENSITIVE_TRIPWIRE_PATH"), "{error}");
        let pending = state.policy.pending_approvals();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id.clone();
        state.policy.resolve_approval(&id, true).unwrap();
        let pass = begin(&state, req).expect("批准后应放行");
        assert_eq!(pass.decision, "HITL_APPROVED");
        pass.commit(&state);
        let verification = {
            let database = state.database.lock().unwrap();
            crate::ledger::verify(&database).unwrap()
        };
        assert!(verification.ok, "{}", verification.message);
    }

    #[test]
    fn deny_is_written_to_ledger() {
        let state = app_state();
        let req = GateRequest::new(
            "net.http_req",
            Caller::Human,
            json!({"url": "http://169.254.169.254/latest/meta-data/"}),
        );
        let error = begin(&state, req).expect_err("应拒绝");
        assert!(error.contains("CLOUD_METADATA_BLOCKED"), "{error}");
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].phase, "DENIED");
        assert_eq!(entries[0].decision, "DENY");
    }

    #[test]
    fn denial_envelope_is_identical_for_human_and_mcp() {
        let state = app_state();
        let params = json!({"url": "http://169.254.169.254/latest/meta-data/"});
        let human = begin(
            &state,
            GateRequest::new("net.http_req", Caller::Human, params.clone()),
        )
        .expect_err("human 应被拒绝");
        let mcp = begin(
            &state,
            GateRequest::new("net.http_req", Caller::Mcp, params),
        )
        .expect_err("mcp 应被拒绝");
        assert_eq!(human, mcp, "GUI 与 MCP 应得到同一拒绝信封");
        assert!(human.contains("CLOUD_METADATA_BLOCKED"), "{human}");
    }

    #[test]
    fn run_commits_and_fails_with_terminal_entries() {
        let state = app_state();
        let req = GateRequest::new("fs.write", Caller::Human, json!({"path": "/tmp/a"}));
        let ok = run(&state, req.clone(), || Ok(42)).unwrap();
        assert_eq!(ok, 42);
        let _ = run(&state, req, || Err::<(), _>("boom".to_string())).unwrap_err();
        let database = state.database.lock().unwrap();
        let entries = database.ledger_entries_ascending().unwrap();
        let phases: Vec<&str> = entries.iter().map(|entry| entry.phase.as_str()).collect();
        assert_eq!(phases, vec!["PENDING", "COMMITTED", "PENDING", "FAILED"]);

        let _ = Database::open(":memory:");
    }
}
