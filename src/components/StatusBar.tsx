import { useEffect, useState } from "react";
import { TerminalSquare, Layers, Wifi, WifiOff } from "lucide-react";
import { api } from "../api";
import type { AppSettings, SessionInfo } from "../api";
import { LedgerDrawer } from "./LedgerDrawer";
import { JobsDrawer } from "./JobsDrawer";

export function StatusBar({
  activeSessionCount = 0,
  aiOpen = false,
  onToggleAi,
}: {
  activeSessionCount?: number;
  aiOpen?: boolean;
  onToggleAi?: () => void;
}) {
  const [ledgerOpen, setLedgerOpen] = useState(false);
  const [jobsOpen, setJobsOpen] = useState(false);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [sessionCount, setSessionCount] = useState(activeSessionCount);

  useEffect(() => {
    void api.getSettings().then(setSettings).catch(() => {});
    void api.listSessions().then((s: SessionInfo[]) => setSessionCount(s.length)).catch(() => {});
    const interval = setInterval(() => {
      void api.listSessions().then((s: SessionInfo[]) => setSessionCount(s.length)).catch(() => {});
    }, 15000);
    const openLedger = () => {
      setJobsOpen(false);
      setLedgerOpen(true);
    };
    const openJobs = () => {
      setLedgerOpen(false);
      setJobsOpen(true);
    };
    window.addEventListener("dsw:open-ledger", openLedger);
    window.addEventListener("dsw:open-jobs", openJobs);
    return () => {
      clearInterval(interval);
      window.removeEventListener("dsw:open-ledger", openLedger);
      window.removeEventListener("dsw:open-jobs", openJobs);
    };
  }, []);

  return (
    <>
    <footer className="status-bar">
      <div className="status-bar-left">
        <span className="status-indicator">
          {settings?.httpEnabled ? (
            <>
              <span className="dot online" />
              <span style={{ color: "var(--ok)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                <Wifi size={12} />
                真实网络协议已就绪
              </span>
            </>
          ) : (
            <>
              <span className="dot offline" />
              <span style={{ color: "var(--text-faint)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                <WifiOff size={12} />
                本地 Mock 安全沙箱模式
              </span>
            </>
          )}
        </span>
        {settings?.proxy && (
          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, color: "var(--text-dim)" }}>
            代理: {settings.proxy}
          </span>
        )}
      </div>

      <div className="status-bar-right">
        <button
          className="status-trigger"
          onClick={() => {
            setJobsOpen(false);
            setLedgerOpen((open) => !open);
          }}
          title="策略记录与审计账本"
        >
          策略记录
        </button>
        <button
          className={`status-trigger ${jobsOpen ? "active" : ""}`}
          onClick={() => {
            setLedgerOpen(false);
            setJobsOpen((open) => !open);
          }}
          title="异步任务票据"
          aria-pressed={jobsOpen}
        >
          异步任务
        </button>
        {onToggleAi && (
          <button
            className={`status-trigger ${aiOpen ? "active" : ""}`}
            onClick={onToggleAi}
            title="AI 协同 / 待审批 (Ctrl+J)"
            aria-pressed={aiOpen}
          >
            AI 协同
          </button>
        )}
        <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          <TerminalSquare size={12} color="var(--accent)" />
          活跃会话: <strong>{sessionCount}</strong>
        </span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          <Layers size={12} />
          DoSword v0.1.0 (Core Engine v2.0)
        </span>
      </div>
    </footer>
    <LedgerDrawer open={ledgerOpen} onClose={() => setLedgerOpen(false)} />
    <JobsDrawer open={jobsOpen} onClose={() => setJobsOpen(false)} />
    </>
  );
}
