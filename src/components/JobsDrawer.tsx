import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { OpEnvelope, OpJob } from "../api";
import { UntrustedText } from "./UntrustedText";

export type JobsClient = {
  list: (limit?: number) => Promise<OpJob[]>;
  cancel: (jobId: string) => Promise<OpEnvelope>;
};

const defaultClient: JobsClient = {
  list: (limit) => api.opJobList(limit),
  cancel: (jobId) => api.opInvoke({ op: "job.cancel", params: { jobId } }),
};

const STATUS_LABELS: Record<string, string> = {
  queued: "排队中",
  running: "执行中",
  succeeded: "已完成",
  failed: "失败",
  cancelled: "已取消",
  interrupted: "已中断",
};

/** 异步任务票据抽屉（底栏「异步任务」触发器打开）。关闭时返回 null。 */
export function JobsDrawer({
  open,
  onClose,
  client = defaultClient,
  pollMs = 3000,
}: {
  open: boolean;
  onClose: () => void;
  client?: JobsClient;
  /** 打开期间的轮询间隔（毫秒）；测试可传 0 关闭轮询。 */
  pollMs?: number;
}) {
  const [jobs, setJobs] = useState<OpJob[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [cancelling, setCancelling] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setJobs(await client.list(50));
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (!open) return;
    void load();
    if (pollMs <= 0) return;
    const timer = setInterval(() => {
      void load();
    }, pollMs);
    return () => clearInterval(timer);
  }, [open, load, pollMs]);

  async function cancel(job: OpJob) {
    setCancelling(job.id);
    setError("");
    try {
      await client.cancel(job.id);
      await load();
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setCancelling(null);
    }
  }

  if (!open) return null;

  return (
    <section className="ledger-drawer jobs-drawer" aria-label="异步任务">
      <header className="ledger-drawer-head">
        <div>
          <p className="eyebrow">ASYNC JOBS</p>
          <strong>异步任务票据</strong>
        </div>
        <div className="ledger-drawer-actions">
          <button
            className="button compact secondary"
            onClick={() => void load()}
            disabled={loading}
          >
            刷新
          </button>
          <button className="icon-button" onClick={onClose} aria-label="关闭异步任务">
            ×
          </button>
        </div>
      </header>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <div className="ledger-list">
        {jobs.map((job) => {
          const active = job.status === "queued" || job.status === "running";
          return (
            <div className="ledger-row job-row" key={job.id} data-status={job.status}>
              <div className="ledger-row-head">
                <code>{job.op}</code>
                <span className={`job-status status-${job.status}`}>
                  {STATUS_LABELS[job.status] ?? job.status}
                </span>
                <span className="muted">job {job.id.slice(0, 12)}</span>
                <span className="muted">摘要 {job.paramsDigest.slice(0, 12)}</span>
                <span className="muted">{job.createdAt}</span>
                {active && (
                  <button
                    className="button compact danger"
                    disabled={cancelling === job.id}
                    onClick={() => void cancel(job)}
                  >
                    取消
                  </button>
                )}
              </div>
              {job.error && <UntrustedText text={job.error} />}
              {job.result && (
                <span className="muted">
                  结果：{job.result.status} · {job.result.executionMode}
                </span>
              )}
            </div>
          );
        })}
        {!loading && jobs.length === 0 && <p className="muted">暂无异步任务。</p>}
      </div>
    </section>
  );
}
