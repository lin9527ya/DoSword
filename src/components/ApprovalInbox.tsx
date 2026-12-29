import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorText } from "../api";
import type { PolicyApproval } from "../api";
import { UntrustedText } from "./UntrustedText";

export type ApprovalClient = {
  list: () => Promise<PolicyApproval[]>;
  resolve: (id: string, approve: boolean, reason?: string) => Promise<PolicyApproval>;
};

const defaultClient: ApprovalClient = {
  list: () => api.policyPendingApprovals(),
  resolve: (id, approve, reason) => api.policyResolveApproval(id, approve, reason),
};

export type ApprovalRiskLevel = "high" | "medium" | "low";

export type ApprovalRisk = {
  level: ApprovalRiskLevel;
  label: string;
};

/** 根据操作原语归类风险等级，用于审批卡片徽标与批量聚合。 */
export function approvalRisk(op: string): ApprovalRisk {
  const normalized = (op || "").trim().toLowerCase();
  if (
    normalized === "os.exec" ||
    normalized.startsWith("memshell.") ||
    normalized.startsWith("playbook.") ||
    normalized.startsWith("tunnel.")
  ) {
    return { level: "high", label: "L3 高危" };
  }
  if (
    /^fs\.(write|delete|rename|mkdir|touch)$/.test(normalized) ||
    normalized.startsWith("db.") ||
    normalized === "net.http_req" ||
    normalized.startsWith("plugin.") ||
    normalized.startsWith("proxy.")
  ) {
    return { level: "medium", label: "L2 中风险" };
  }
  return { level: "low", label: "L1 低风险" };
}

/**
 * 审批收件箱：消费策略网关的统一审批队列（GUI / MCP / Playbook 共用）。
 * 参数摘要与目标均来自被控端，按不可信数据纯文本渲染。
 */
export function ApprovalInbox({
  client = defaultClient,
  onResolved,
  cooldownMs = 300,
}: {
  client?: ApprovalClient;
  onResolved?: () => void;
  /** 审批冷静期（毫秒）：首次点击后延迟执行，默认 300ms；测试可传 0。 */
  cooldownMs?: number;
}) {
  const [items, setItems] = useState<PolicyApproval[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [cooling, setCooling] = useState<string | null>(null);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setItems(await client.list());
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(
    () => () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    },
    [],
  );

  async function commitResolve(
    item: PolicyApproval,
    approve: boolean,
    reason?: string,
  ) {
    setBusyId(item.id);
    setError("");
    try {
      const note = reason?.trim();
      if (note) {
        await client.resolve(item.id, approve, note);
      } else {
        await client.resolve(item.id, approve);
      }
      setItems((prev) => prev.filter((entry) => entry.id !== item.id));
      onResolved?.();
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusyId(null);
      setCooling(null);
    }
  }

  function requestResolve(item: PolicyApproval, approve: boolean) {
    if (busyId || cooling) return;
    const reason = reasons[item.id] ?? "";
    if (cooldownMs <= 0) {
      void commitResolve(item, approve, reason);
      return;
    }
    // 300ms 冷静期：防误触与双击重复提交，期内两个按钮都锁定。
    setCooling(item.id);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      void commitResolve(item, approve, reason);
    }, cooldownMs);
  }

  const riskSummary = useMemo(() => {
    const counts: Record<ApprovalRiskLevel, number> = { high: 0, medium: 0, low: 0 };
    for (const item of items) {
      counts[approvalRisk(item.op).level] += 1;
    }
    return counts;
  }, [items]);

  return (
    <section className="approval-inbox" aria-label="待审批">
      <header className="approval-inbox-head">
        <strong>待审批</strong>
        {items.length > 0 && (
          <span className="approval-aggregate" data-testid="approval-aggregate">
            {items.length} 项 · 高危 {riskSummary.high} · 中风险 {riskSummary.medium} · 低风险{" "}
            {riskSummary.low}
          </span>
        )}
        <button
          className="button compact secondary"
          onClick={() => void load()}
          disabled={loading}
        >
          刷新
        </button>
      </header>
      {loading && <p className="muted">正在加载审批队列…</p>}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      {!loading && !error && items.length === 0 && (
        <p className="muted">当前没有待审批操作。</p>
      )}
      {items.length > 0 && (
        <ul className="approval-list">
          {items.map((item) => {
            const risk = approvalRisk(item.op);
            const locked = busyId === item.id || cooling !== null;
            return (
            <li
              key={item.id}
              className={`approval-card risk-${risk.level}`}
              data-op={item.op}
              data-risk={risk.level}
            >
              <div className="approval-op">
                <code>{item.op}</code>
                <span className={`risk-badge risk-${risk.level}`}>{risk.label}</span>
              </div>
              <div className="approval-target">
                <UntrustedText text={item.target || "-"} />
              </div>
              <div className="approval-summary">
                <UntrustedText text={item.summary} />
              </div>
              <div className="approval-meta">
                id {item.id.slice(0, 8)} · 摘要 {(item.paramsDigest || "").slice(0, 16)}
              </div>
              <input
                className="approval-reason"
                aria-label={`审批理由-${item.id}`}
                placeholder="理由（可选，Break-Glass 备案）"
                value={reasons[item.id] ?? ""}
                disabled={locked}
                onChange={(event) =>
                  setReasons((prev) => ({ ...prev, [item.id]: event.target.value }))
                }
              />
              {cooling === item.id && (
                <div className="approval-cooldown" role="status">
                  冷静期确认中…（{cooldownMs}ms 后执行）
                </div>
              )}
              <div className="approval-actions">
                <button
                  className="button compact primary"
                  disabled={locked}
                  onClick={() => requestResolve(item, true)}
                >
                  批准
                </button>
                <button
                  className="button compact danger"
                  disabled={locked}
                  onClick={() => requestResolve(item, false)}
                >
                  拒绝
                </button>
              </div>
            </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
