import { useEffect, useState } from "react";
import { api } from "../api";
import type { PolicyStatus } from "../api";

/**
 * 顶栏 OPSEC 状态胶囊：展示策略网关熔断状态与待审批数。
 * 平时安静；仅降级 / 冻结时变色。点击打开 AI 协同抽屉（待审批）。
 */
export function OpsecCapsule({
  active = true,
  onOpen,
}: {
  active?: boolean;
  onOpen?: () => void;
}) {
  const [status, setStatus] = useState<PolicyStatus | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const load = () => {
      void api
        .policyStatus()
        .then((next) => {
          if (!cancelled) setStatus(next);
        })
        .catch(() => {});
    };
    load();
    const interval = setInterval(load, 15000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [active]);

  const state = status?.circuitState ?? "NORMAL";
  const label =
    state === "FROZEN" ? "已冻结" : state === "DEGRADED" ? "降级审慎" : "低噪策略";

  return (
    <button
      type="button"
      className={`opsec-capsule state-${state.toLowerCase()}`}
      onClick={onOpen}
      title="OPSEC 策略状态（点击查看待审批）"
    >
      <span className="opsec-dot" />
      <span>{label}</span>
      {status && status.pendingApprovals > 0 && (
        <span className="opsec-pending">待审批 {status.pendingApprovals}</span>
      )}
    </button>
  );
}
