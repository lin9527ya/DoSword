import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { PolicyApproval } from "../api";
import { UntrustedText } from "./UntrustedText";

export type ApprovalClient = {
  list: () => Promise<PolicyApproval[]>;
  resolve: (id: string, approve: boolean) => Promise<PolicyApproval>;
};

const defaultClient: ApprovalClient = {
  list: () => api.policyPendingApprovals(),
  resolve: (id, approve) => api.policyResolveApproval(id, approve),
};

/**
 * 审批收件箱：消费策略网关的统一审批队列（GUI / MCP / Playbook 共用）。
 * 参数摘要与目标均来自被控端，按不可信数据纯文本渲染。
 */
export function ApprovalInbox({
  client = defaultClient,
  onResolved,
}: {
  client?: ApprovalClient;
  onResolved?: () => void;
}) {
  const [items, setItems] = useState<PolicyApproval[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);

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

  async function resolve(item: PolicyApproval, approve: boolean) {
    setBusyId(item.id);
    setError("");
    try {
      await client.resolve(item.id, approve);
      setItems((prev) => prev.filter((entry) => entry.id !== item.id));
      onResolved?.();
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="approval-inbox" aria-label="待审批">
      <header className="approval-inbox-head">
        <strong>待审批</strong>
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
          {items.map((item) => (
            <li key={item.id} className="approval-card" data-op={item.op}>
              <div className="approval-op">
                <code>{item.op}</code>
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
              <div className="approval-actions">
                <button
                  className="button compact primary"
                  disabled={busyId === item.id}
                  onClick={() => void resolve(item, true)}
                >
                  批准
                </button>
                <button
                  className="button compact danger"
                  disabled={busyId === item.id}
                  onClick={() => void resolve(item, false)}
                >
                  拒绝
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
