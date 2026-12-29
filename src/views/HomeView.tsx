import { useCallback, useEffect, useState } from "react";
import { api, errorText, shortTime } from "../api";
import type { Dashboard, ShellPage, ShellQuery, ShellSummary } from "../api";
import type { View } from "./types";

export type HomeClient = {
  dashboard: () => Promise<Dashboard>;
  queryShells: (query: ShellQuery) => Promise<ShellPage>;
};

const defaultClient: HomeClient = {
  dashboard: () => api.dashboard(),
  queryShells: (query) => api.queryShells(query),
};

/**
 * 第一段：极简资产首页（文档 11）。搜索 + 工作区胶囊 + 资产表格；
 * 双击或点「打开」进入单会话工作区（两段式切换）。
 */
export function HomeView({
  onNavigate,
  client = defaultClient,
}: {
  onNavigate: (view: View) => void;
  client?: HomeClient;
}) {
  const [shells, setShells] = useState<ShellSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [workspaces, setWorkspaces] = useState<Dashboard["workspaces"]>([]);
  const [query, setQuery] = useState("");
  const [workspaceId, setWorkspaceId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    void client
      .dashboard()
      .then((data) => {
        if (!cancelled) setWorkspaces(data.workspaces);
      })
      .catch((cause) => {
        if (!cancelled) setError(errorText(cause));
      });
    return () => {
      cancelled = true;
    };
  }, [client]);

  const loadShells = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await client.queryShells({
        query: query.trim() || null,
        workspaceId,
        tag: null,
        status: null,
        offset: null,
        limit: 100,
      });
      setShells(page.items);
      setTotal(page.total);
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client, query, workspaceId]);

  useEffect(() => {
    void loadShells();
  }, [loadShells]);

  const openShell = (shell: ShellSummary) => {
    onNavigate({ kind: "shell", shellId: shell.id, shellName: shell.name });
  };

  return (
    <section className="home-view">
      <header className="home-toolbar">
        <div className="home-title">
          <p className="eyebrow">ASSET HOME</p>
          <h1>资产首页</h1>
        </div>
        <label className="search home-search">
          <span className="sr-only">搜索资产</span>
          <input
            aria-label="搜索资产"
            placeholder="搜索名称 / URL / 标签…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </label>
        <div className="home-actions">
          <button
            className="button primary compact"
            onClick={() => onNavigate({ kind: "dashboard" })}
          >
            + 新建连接
          </button>
          <button
            className="button secondary compact"
            onClick={() => onNavigate({ kind: "settings" })}
          >
            全局设置
          </button>
        </div>
      </header>

      <div className="home-capsules" role="tablist" aria-label="工作区筛选">
        <button
          role="tab"
          aria-selected={workspaceId === null}
          className={`home-capsule ${workspaceId === null ? "active" : ""}`}
          onClick={() => setWorkspaceId(null)}
        >
          全部
        </button>
        {workspaces.map((workspace) => (
          <button
            key={workspace.id}
            role="tab"
            aria-selected={workspaceId === workspace.id}
            className={`home-capsule ${workspaceId === workspace.id ? "active" : ""}`}
            onClick={() => setWorkspaceId(workspace.id)}
          >
            {workspace.name}
          </button>
        ))}
      </div>

      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}

      <div className="panel home-table-panel">
        <div className="home-table-meta">
          <span>共 {total} 个目标</span>
          {loading && <span className="muted">加载中…</span>}
        </div>
        <table className="home-table">
          <thead>
            <tr>
              <th>目标名称 / URL</th>
              <th>运行时与协议</th>
              <th>状态</th>
              <th>标签</th>
              <th>最近操作</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {shells.map((shell) => (
              <tr
                key={shell.id}
                className="home-shell-row"
                onDoubleClick={() => openShell(shell)}
              >
                <td>
                  <strong>{shell.name}</strong>
                  <code className="home-endpoint">{shell.endpoint}</code>
                </td>
                <td>{shell.runtime.toUpperCase()} · {shell.protocolId}</td>
                <td>
                  <span className={`status-badge ${shell.status}`}>{shell.status}</span>
                </td>
                <td>{shell.tags.join(" / ") || "—"}</td>
                <td>{shortTime(shell.lastConnectedAt)}</td>
                <td>
                  <button
                    className="button compact secondary"
                    onClick={() => openShell(shell)}
                  >
                    打开
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!loading && shells.length === 0 && (
          <div className="empty-state home-empty">
            <strong>没有匹配的资产</strong>
            <p>调整搜索 / 工作区筛选，或前往「新建连接」登记目标。</p>
          </div>
        )}
      </div>
    </section>
  );
}
