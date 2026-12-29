import { useState } from "react";
import { ApprovalInbox, type ApprovalClient } from "./ApprovalInbox";

/**
 * 右侧 AI 协同抽屉（文档 11）：关闭时完全不渲染（0px），不占布局。
 * 当前没有内置 Copilot；"助手流"页仅说明纯手工协同模式，待审批页消费策略网关队列。
 */
export function AiDrawer({
  open,
  onClose,
  client,
}: {
  open: boolean;
  onClose: () => void;
  client?: ApprovalClient;
}) {
  const [tab, setTab] = useState<"assistant" | "approvals">("assistant");
  if (!open) return null;
  return (
    <aside className="ai-drawer" aria-label="AI 协同">
      <header className="ai-drawer-head">
        <div>
          <p className="eyebrow">AI COLLABORATION</p>
          <strong>协同抽屉</strong>
        </div>
        <button className="icon-button" onClick={onClose} aria-label="关闭 AI 协同">
          ×
        </button>
      </header>
      <div className="ai-drawer-tabs" role="tablist">
        <button
          role="tab"
          aria-selected={tab === "assistant"}
          className={`ai-drawer-tab ${tab === "assistant" ? "active" : ""}`}
          onClick={() => setTab("assistant")}
        >
          助手流
        </button>
        <button
          role="tab"
          aria-selected={tab === "approvals"}
          className={`ai-drawer-tab ${tab === "approvals" ? "active" : ""}`}
          onClick={() => setTab("approvals")}
        >
          待审批
        </button>
      </div>
      <div className="ai-drawer-body">
        {tab === "assistant" ? (
          <div className="ai-placeholder">
            <p>当前为纯手工协同模式：内置 Copilot 尚未接入（见 docs/17）。</p>
            <p>关闭此抽屉不会影响任何手工能力；待审批操作请切到「待审批」页。</p>
          </div>
        ) : (
          <ApprovalInbox client={client} />
        )}
      </div>
    </aside>
  );
}
