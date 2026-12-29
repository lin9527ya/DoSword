import { useCallback, useEffect, useMemo, useState } from "react";
import { api, errorText } from "../api";
import type { KgGraph, KgNode, KgQuery, KgStats } from "../api";
import { UntrustedText } from "./UntrustedText";

export type KgClient = {
  query: (query: KgQuery) => Promise<KgGraph>;
  stats: () => Promise<KgStats>;
  approve: (nodeId: string) => Promise<KgNode>;
  reject: (hypothesisId: string, reason: string) => Promise<KgNode>;
};

const defaultClient: KgClient = {
  query: (query) => api.kgQuery(query),
  stats: () => api.kgStats(),
  approve: (nodeId) => api.kgApproveNode(nodeId),
  reject: (hypothesisId, reason) => api.kgRejectHypothesis(hypothesisId, reason),
};

const EMPTY_STATS: KgStats = {
  nodes: 0,
  facts: 0,
  hypotheses: 0,
  edges: 0,
  stale: 0,
  untrustedWithheld: 0,
};

/** 目标知识图谱面板：事实/假设双轨、污点批准、显式拒绝假设。 */
export function KgPanel({
  client = defaultClient,
  active = true,
}: {
  client?: KgClient;
  active?: boolean;
}) {
  const [graph, setGraph] = useState<KgGraph>({ nodes: [], edges: [] });
  const [stats, setStats] = useState<KgStats>(EMPTY_STATS);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [rejectReasons, setRejectReasons] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [formError, setFormError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [nextGraph, nextStats] = await Promise.all([
        client.query({ limit: 200 }),
        client.stats(),
      ]);
      setGraph(nextGraph);
      setStats(nextStats);
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (active) void load();
  }, [active, load]);

  const visibleNodes = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return graph.nodes;
    return graph.nodes.filter((node) =>
      `${node.id} ${node.name} ${node.nodeType} ${node.status}`
        .toLowerCase()
        .includes(needle),
    );
  }, [graph.nodes, filter]);

  const facts = visibleNodes.filter((node) => node.track === "fact");
  const hypotheses = visibleNodes.filter((node) => node.track !== "fact");

  async function approve(node: KgNode) {
    setBusyId(node.id);
    setFormError("");
    try {
      const updated = await client.approve(node.id);
      setGraph((prev) => ({
        ...prev,
        nodes: prev.nodes.map((item) => (item.id === updated.id ? updated : item)),
      }));
    } catch (cause) {
      setFormError(errorText(cause));
    } finally {
      setBusyId(null);
    }
  }

  async function reject(node: KgNode) {
    const reason = (rejectReasons[node.id] ?? "").trim();
    if (!reason) {
      setFormError("拒绝假设必须填写理由");
      return;
    }
    setBusyId(node.id);
    setFormError("");
    try {
      const updated = await client.reject(node.id, reason);
      setGraph((prev) => ({
        ...prev,
        nodes: prev.nodes.map((item) => (item.id === updated.id ? updated : item)),
      }));
      setRejectReasons((prev) => {
        const next = { ...prev };
        delete next[node.id];
        return next;
      });
    } catch (cause) {
      setFormError(errorText(cause));
    } finally {
      setBusyId(null);
    }
  }

  function renderNode(node: KgNode) {
    const isRejected = node.status === "rejected";
    const untrusted = node.trustLevel === "untrusted_target_data";
    const needsApproval = untrusted && !node.contextApproved;
    return (
      <li key={node.id} className="kg-node" data-track={node.track} data-status={node.status}>
        <div className="kg-node-head">
          <code>{node.nodeType}</code>
          <strong>{node.name || node.id}</strong>
          <span className={`kg-status status-${node.status}`}>{node.status}</span>
          {node.track === "hypothesis" && (
            <span className="kg-track">假设 · 置信度 {node.confidence}</span>
          )}
          {untrusted && <span className="kg-taint">不可信数据</span>}
          <span className="muted">{node.instanceScope}</span>
        </div>
        <div className="kg-node-attrs">
          <UntrustedText
            text={JSON.stringify({ attrs: node.attrs, evidence: node.evidence })}
          />
        </div>
        {needsApproval && (
          <div className="kg-node-actions">
            <button
              className="button compact secondary"
              disabled={busyId === node.id}
              onClick={() => void approve(node)}
            >
              批准入上下文
            </button>
          </div>
        )}
        {node.track === "hypothesis" && !isRejected && (
          <div className="kg-node-actions">
            <input
              className="input"
              aria-label={`拒绝理由-${node.id}`}
              placeholder="拒绝理由（必填）"
              value={rejectReasons[node.id] ?? ""}
              onChange={(event) =>
                setRejectReasons((prev) => ({ ...prev, [node.id]: event.target.value }))
              }
            />
            <button
              className="button compact danger"
              disabled={busyId === node.id}
              onClick={() => void reject(node)}
            >
              拒绝假设
            </button>
          </div>
        )}
      </li>
    );
  }

  return (
    <section className="kg-panel" aria-label="目标知识图谱">
      <header className="kg-panel-head">
        <div>
          <p className="eyebrow">TARGET KNOWLEDGE GRAPH</p>
          <strong>目标知识图谱</strong>
        </div>
        <div className="kg-stats" data-testid="kg-stats">
          节点 {stats.nodes} · 事实 {stats.facts} · 假设 {stats.hypotheses} · 边{" "}
          {stats.edges} · 过期 {stats.stale} · 扣留 {stats.untrustedWithheld}
        </div>
        <input
          className="input"
          aria-label="过滤图谱"
          placeholder="按名称 / 类型 / 状态过滤"
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
        />
        <button
          className="button compact secondary"
          onClick={() => void load()}
          disabled={loading}
        >
          刷新
        </button>
      </header>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      {formError && (
        <p role="alert" className="error-text">
          {formError}
        </p>
      )}
      {loading && graph.nodes.length === 0 && <p className="muted">正在加载图谱…</p>}
      {!loading && graph.nodes.length === 0 && !error && (
        <p className="muted">图谱为空：通过命令或 MCP 工具写入事实 / 假设。</p>
      )}
      {facts.length > 0 && (
        <div className="kg-section">
          <h3>确定性事实（{facts.length}）</h3>
          <ul className="kg-list">{facts.map(renderNode)}</ul>
        </div>
      )}
      {hypotheses.length > 0 && (
        <div className="kg-section">
          <h3>未核验假设（{hypotheses.length}）</h3>
          <ul className="kg-list">{hypotheses.map(renderNode)}</ul>
        </div>
      )}
      {graph.edges.length > 0 && (
        <div className="kg-section">
          <h3>关系边（{graph.edges.length}）</h3>
          <ul className="kg-edges">
            {graph.edges.map((edge) => (
              <li key={edge.id}>
                <code>{edge.srcId}</code> —{edge.edgeType}→ <code>{edge.dstId}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
