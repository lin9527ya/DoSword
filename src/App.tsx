import { useCallback, useEffect, useMemo, useState } from "react";
import { api, errorText } from "./api";
import type { PolicyCircuitState } from "./api";
import { Layout } from "./components/Layout";
import { DashboardView } from "./views/DashboardView";
import { HomeView } from "./views/HomeView";
import { SessionsView } from "./views/SessionsView";
import { RequestDebugView } from "./views/RequestDebugView";
import { GlobalFilesView } from "./views/GlobalFilesView";
import { GlobalDatabaseView } from "./views/GlobalDatabaseView";
import { OrchestrationView } from "./views/OrchestrationView";
import { ProxyChainView } from "./views/ProxyChainView";
import { PlaybookView } from "./views/PlaybookView";
import { SettingsView } from "./views/SettingsView";
import { AuditView } from "./views/AuditView";
import { ShellDetailView } from "./shells/ShellDetailView";
import { ToastProvider, useToast } from "./components/Toast";
import { AiDrawer } from "./components/AiDrawer";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { ErrorBoundary } from "./components/common";
import { applyTheme } from "./theme";
import type { ShellTab, View } from "./views/types";
import "./styles/base.css";
import "./styles/layout.css";
import "./styles/views.css";
import "./styles/widgets.css";
import "./styles/workbench.css";

let tabSeq = 1;

function AppContent() {
  const toast = useToast();
  const [mainView, setMainView] = useState<View>({ kind: "home" });
  const [shellTabs, setShellTabs] = useState<ShellTab[]>([]);
  const [activeTab, setActiveTab] = useState<string | null>(null);
  const [aiOpen, setAiOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    applyTheme();
  }, []);

  // 后端安全审计告警（如 SOCKS5 认证失败锁定）→ 全局 Toast。
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<{ message?: string; detail?: string; action?: string }>(
          "dosword://audit-alert",
          (event) => {
            const message = event.payload?.message || event.payload?.detail || "安全审计告警";
            toast.error(message, "安全审计告警");
          },
        ),
      )
      .then((dispose) => {
        unlisten = dispose;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [toast]);

  const navigate = useCallback(
    (view: View) => {
      if (view.kind === "shell") {
        const existing = shellTabs.find((tab) => tab.shellId === view.shellId);
        if (existing) {
          if (view.sessionId && existing.sessionId !== view.sessionId) {
            setShellTabs((prev) =>
              prev.map((t) =>
                t.id === existing.id
                  ? { ...t, sessionId: view.sessionId, name: view.shellName ?? t.name }
                  : t,
              ),
            );
          }
          setActiveTab(existing.id);
        } else {
          const newTabId = `shell-${tabSeq++}`;
          const newTab: ShellTab = {
            id: newTabId,
            shellId: view.shellId,
            sessionId: view.sessionId,
            name: view.shellName,
          };
          setShellTabs((prev) => [...prev, newTab]);
          setActiveTab(newTabId);
        }
      } else {
        // 切换至主功能视图时，清空当前活跃 shell 标签，确保立即呈现所选主视图
        setActiveTab(null);
        setMainView(view);
      }
    },
    [shellTabs],
  );

  const closeTab = useCallback((id: string) => {
    setShellTabs((prev) => {
      const index = prev.findIndex((tab) => tab.id === id);
      const closing = prev[index];
      // 关闭标签即断开该 Shell 的会话：此前只改数组，会话会一直活到 TTL（4h），
      // 在「终端会话」页仍可见可用，属于隐式泄漏（PTY 也一并级联清理）。
      if (closing?.sessionId) {
        void api.disconnectShell(closing.sessionId).catch(() => {});
      }
      const next = prev.filter((tab) => tab.id !== id);
      setActiveTab((current) => {
        if (current !== id) return current;
        if (next.length === 0) return null;
        return next[Math.min(index, next.length - 1)].id;
      });
      return next;
    });
  }, []);

  const activeShell = shellTabs.find((tab) => tab.id === activeTab) ?? null;

  // 全局快捷键：Ctrl/Cmd+K 命令面板，Ctrl/Cmd+J AI 协同 / 待审批抽屉。
  useEffect(() => {
    const isEditableTarget = (target: EventTarget | null): boolean => {
      const element = target as HTMLElement | null;
      if (!element || !element.tagName) return false;
      const tag = element.tagName.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return true;
      if (element.isContentEditable) return true;
      return !!element.closest?.(".xterm, .terminal-box, [data-shortcut-scope]");
    };
    const handler = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || isEditableTarget(event.target)) return;
      const key = event.key.toLowerCase();
      if (key === "k") {
        event.preventDefault();
        setPaletteOpen(true);
      } else if (key === "j") {
        event.preventDefault();
        setAiOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  const refreshShells = useCallback(() => {
    void api
      .refreshShellStatus()
      .then((shells) => toast.success(`已刷新 ${shells.length} 个 Shell 状态`, "状态刷新"))
      .catch((cause) => toast.error(errorText(cause), "刷新失败"));
  }, [toast]);

  const setCircuit = useCallback(
    (circuit: PolicyCircuitState) => {
      void api
        .policySetCircuit(circuit)
        .then(() => {
          toast.success(`策略档位已切换为 ${circuit}`, "策略网关");
          window.dispatchEvent(
            new CustomEvent("dsw:policy-changed", { detail: circuit }),
          );
        })
        .catch((cause) => toast.error(errorText(cause), "策略档位切换失败"));
    },
    [toast],
  );

  const paletteActions = useMemo<PaletteAction[]>(
    () => [
      { id: "nav-home", label: "前往资产首页", run: () => navigate({ kind: "home" }) },
      {
        id: "action-refresh-shells",
        label: "动作：刷新 Shell 状态",
        hint: "ACTION",
        run: refreshShells,
      },
      {
        id: "action-open-ledger",
        label: "动作：打开策略记录账本",
        hint: "ACTION",
        run: () => window.dispatchEvent(new CustomEvent("dsw:open-ledger")),
      },
      {
        id: "action-open-jobs",
        label: "动作：打开异步任务票据",
        hint: "ACTION",
        run: () => window.dispatchEvent(new CustomEvent("dsw:open-jobs")),
      },
      {
        id: "action-policy-normal",
        label: "策略档位：NORMAL（正常）",
        hint: "POLICY",
        run: () => setCircuit("NORMAL"),
      },
      {
        id: "action-policy-degraded",
        label: "策略档位：DEGRADED（降级）",
        hint: "POLICY",
        run: () => setCircuit("DEGRADED"),
      },
      {
        id: "action-policy-frozen",
        label: "策略档位：FROZEN（熔断）",
        hint: "POLICY",
        run: () => setCircuit("FROZEN"),
      },
      { id: "nav-dashboard", label: "工作区总览 / 新建连接", hint: "Ctrl+N", run: () => navigate({ kind: "dashboard" }) },
      { id: "nav-sessions", label: "终端会话", hint: "Ctrl+T", run: () => navigate({ kind: "sessions" }) },
      { id: "nav-debug", label: "请求调试", hint: "Ctrl+R", run: () => navigate({ kind: "debug" }) },
      { id: "nav-files", label: "批量文件", hint: "Ctrl+M", run: () => navigate({ kind: "files" }) },
      { id: "nav-database", label: "全局数据库", hint: "Ctrl+D", run: () => navigate({ kind: "database" }) },
      { id: "nav-orchestrate", label: "批量编排", hint: "Ctrl+B", run: () => navigate({ kind: "orchestrate" }) },
      { id: "nav-proxy", label: "代理链", run: () => navigate({ kind: "proxyChain" }) },
      { id: "nav-playbook", label: "剧本编排", run: () => navigate({ kind: "playbook" }) },
      { id: "nav-audit", label: "审计日志", run: () => navigate({ kind: "audit" }) },
      { id: "nav-settings", label: "系统设置", run: () => navigate({ kind: "settings" }) },
      { id: "ai-drawer", label: "AI 协同 / 待审批", hint: "Ctrl+J", run: () => setAiOpen(true) },
    ],
    [navigate, refreshShells, setCircuit],
  );

  return (
      <ErrorBoundary>
        <Layout
          view={activeShell ? { kind: "shell", shellId: activeShell.shellId, sessionId: activeShell.sessionId } : mainView}
          onNavigate={navigate}
          shellTabs={shellTabs}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          onCloseTab={closeTab}
          aiOpen={aiOpen}
          onToggleAi={() => setAiOpen((open) => !open)}
          onOpenPalette={() => setPaletteOpen(true)}
        >
          {/*
            已打开的 Shell 标签**全部常驻挂载**：切 Tab 只切显隐、不重挂载 —— 终端的
            回滚缓冲与视图状态因此保留（此前 `key={activeShell.id}` 会让整树重挂载，
            切回来就只剩一个空终端）。关闭标签时才真正卸载。

            非活动标签把 `active={false}` 传下去，轮询类子组件据此**暂停轮询**：
            隐藏期间的输出留在 socket / 服务端缓冲里，切回来继续读 —— 既不丢数据，
            也不会让后台标签持续向目标发包。
          */}
          {shellTabs.map((tab) => {
            const isActive = activeShell?.id === tab.id;
            return (
              <div
                key={tab.id}
                style={{ display: isActive ? "contents" : "none" }}
                aria-hidden={!isActive}
              >
                <ShellDetailView
                  shellId={tab.shellId}
                  initialSessionId={tab.sessionId}
                  onNavigate={navigate}
                  active={isActive}
                  onToggleAi={() => setAiOpen(true)}
                />
              </div>
            );
          })}
          {!activeShell &&
            (mainView.kind === "home" ? (
              <HomeView onNavigate={navigate} />
            ) : mainView.kind === "dashboard" ? (
              <DashboardView onNavigate={navigate} />
            ) : mainView.kind === "sessions" ? (
              <SessionsView onNavigate={navigate} />
            ) : mainView.kind === "debug" ? (
              <RequestDebugView />
            ) : mainView.kind === "files" ? (
              <GlobalFilesView onNavigate={navigate} />
            ) : mainView.kind === "database" ? (
              <GlobalDatabaseView onNavigate={navigate} />
            ) : mainView.kind === "orchestrate" ? (
              <OrchestrationView />
            ) : mainView.kind === "proxyChain" ? (
              <ProxyChainView />
            ) : mainView.kind === "playbook" ? (
              <PlaybookView />
            ) : mainView.kind === "audit" ? (
              <AuditView />
            ) : (
              <SettingsView />
            ))}
        </Layout>
        <AiDrawer open={aiOpen} onClose={() => setAiOpen(false)} />
        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          actions={paletteActions}
        />
      </ErrorBoundary>
  );
}

function App() {
  return (
    <ToastProvider>
      <AppContent />
    </ToastProvider>
  );
}

export default App;
