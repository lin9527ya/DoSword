import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, Unlock } from "lucide-react";
import { api, errorText } from "../api";
import type { TunnelSocksAuthLock, TunnelSocksInfo } from "../api";
import { ErrorBanner, Panel } from "./common";
import { useToast } from "./Toast";

/** 剩余秒数不超过该阈值时展示/推送“即将到期”提醒。 */
export const LOCK_EXPIRING_SOON_SECS = 10;

export type SocksLockClient = {
  list: () => Promise<TunnelSocksInfo[]>;
  unlock: (
    id: string,
    options?: { sourceIp?: string | null; username?: string | null },
  ) => Promise<unknown>;
};

const defaultClient: SocksLockClient = {
  list: () => api.tunnelSocksList(),
  unlock: (id, options) => api.tunnelSocksUnlock(id, options),
};

export type TimedLock = TunnelSocksAuthLock & { deadlineMs: number };
export type TimedSocksServer = Omit<TunnelSocksInfo, "locks"> & {
  locks: TimedLock[];
};

export function toTimedServers(
  servers: TunnelSocksInfo[],
  nowMs: number,
): TimedSocksServer[] {
  return servers.map((server) => ({
    ...server,
    locks: (server.locks ?? []).map((lock) => ({
      ...lock,
      deadlineMs: nowMs + Math.max(0, lock.remainingSecs) * 1000,
    })),
  }));
}

export function remainingSecs(deadlineMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
}

export function lockScopeLabel(scope: string): string {
  switch (scope) {
    case "ip":
      return "IP";
    case "username":
      return "用户名";
    case "global":
      return "全局";
    default:
      return scope;
  }
}

function lockKey(serverId: string, lock: TimedLock): string {
  return `${serverId}|${lock.scope}|${lock.target}`;
}

function unlockOptionsFor(lock: TimedLock): {
  sourceIp?: string;
  username?: string;
} {
  if (lock.scope === "ip") return { sourceIp: lock.target };
  if (lock.scope === "username") return { username: lock.target };
  return {};
}

/**
 * 本地 SOCKS5 认证锁定状态面板：
 * - 轮询 `tunnel_socks_list` 展示各入口的 IP / 用户名 / 全局锁定与剩余倒计时；
 * - 支持按维度手工解锁、单入口全部解锁（全局锁由全部解锁清除）；
 * - 剩余 ≤10s 推送即将到期提醒，倒计时归零推送到期提醒。
 */
export function SocksLocksPanel({
  client = defaultClient,
  pollIntervalMs = 5000,
  tickMs = 1000,
}: {
  client?: SocksLockClient;
  pollIntervalMs?: number;
  tickMs?: number;
}) {
  const toast = useToast();
  const [servers, setServers] = useState<TimedSocksServer[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const reminderStateRef = useRef<Map<string, "soon" | "expired">>(new Map());

  const load = useCallback(async () => {
    try {
      const list = await client.list();
      const now = Date.now();
      setServers(toTimedServers(list, now));
      setNowMs(now);
      setError("");
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (pollIntervalMs <= 0) return;
    const timer = window.setInterval(() => {
      void load();
    }, pollIntervalMs);
    return () => window.clearInterval(timer);
  }, [load, pollIntervalMs]);

  useEffect(() => {
    if (tickMs <= 0) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), tickMs);
    return () => window.clearInterval(timer);
  }, [tickMs]);

  useEffect(() => {
    const reminders = reminderStateRef.current;
    const present = new Set<string>();
    for (const server of servers) {
      for (const lock of server.locks) {
        const key = lockKey(server.id, lock);
        present.add(key);
        const remaining = remainingSecs(lock.deadlineMs, nowMs);
        const scope = lockScopeLabel(lock.scope);
        if (remaining > LOCK_EXPIRING_SOON_SECS) {
          // 同一目标再次被重新锁定到更长期限时重新武装提醒
          reminders.delete(key);
        } else if (remaining <= 0) {
          if (reminders.get(key) !== "expired") {
            reminders.set(key, "expired");
            toast.info(
              `SOCKS5 锁定已到期：${scope} ${lock.target}（${server.localAddr}）`,
              "锁定到期提醒",
            );
          }
        } else if (
          reminders.get(key) !== "expired" &&
          reminders.get(key) !== "soon"
        ) {
          reminders.set(key, "soon");
          toast.warning(
            `SOCKS5 锁定即将到期：${scope} ${lock.target} 剩余 ${remaining}s`,
            "锁定到期提醒",
          );
        }
      }
    }
    for (const key of Array.from(reminders.keys())) {
      if (!present.has(key)) reminders.delete(key);
    }
  }, [servers, nowMs, toast]);

  const totalLocks = useMemo(
    () => servers.reduce((sum, server) => sum + server.locks.length, 0),
    [servers],
  );
  const expiringSoonCount = useMemo(
    () =>
      servers.reduce(
        (sum, server) =>
          sum +
          server.locks.filter((lock) => {
            const remaining = remainingSecs(lock.deadlineMs, nowMs);
            return remaining > 0 && remaining <= LOCK_EXPIRING_SOON_SECS;
          }).length,
        0,
      ),
    [servers, nowMs],
  );

  async function unlock(
    serverId: string,
    options: { sourceIp?: string; username?: string },
    actionKey: string,
    successMessage: string,
  ) {
    if (busyKey !== null) return;
    setBusyKey(actionKey);
    try {
      await client.unlock(serverId, options);
      toast.success(successMessage, "SOCKS5 解锁");
      await load();
    } catch (cause) {
      toast.error(errorText(cause), "SOCKS5 解锁失败");
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <Panel
      eyebrow="SOCKS5 AUTH LOCKS"
      title="本地 SOCKS5 认证锁定状态"
      className="socks-locks-panel"
      actions={
        <>
          {expiringSoonCount > 0 && (
            <span className="expiry-badge warn" data-testid="socks-expiring-count">
              {expiringSoonCount} 个即将到期
            </span>
          )}
          <button
            type="button"
            className="button compact secondary"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            刷新
          </button>
        </>
      }
    >
      <div className="settings-body" style={{ display: "grid", gap: 12 }}>
        {error && <ErrorBanner message={error} />}
        <p className="form-note" style={{ margin: 0 }}>
          当前 {servers.length} 个本地 SOCKS5 入口，共 {totalLocks} 个认证锁定。
          锁定到期后后端自动恢复；可在此手动解锁（全局锁需执行全部解锁清除）。
        </p>
        {loading && servers.length === 0 ? (
          <p className="form-note">正在加载 SOCKS5 锁定状态…</p>
        ) : servers.length === 0 ? (
          <p className="form-note">当前没有运行中的本地 SOCKS5 入口。</p>
        ) : (
          servers.map((server) => (
            <section
              key={server.id}
              aria-label={`SOCKS5 入口 ${server.localAddr}`}
              style={{
                border: "1px solid var(--border-soft)",
                borderRadius: "var(--radius-md)",
                padding: "10px 12px",
                display: "grid",
                gap: 8,
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <div>
                  <strong>{server.localAddr}</strong>
                  <span
                    className="form-note"
                    style={{ display: "inline", margin: "0 0 0 8px" }}
                  >
                    tunnel {server.tunnelId} · {server.id}
                  </span>
                </div>
                {server.locks.length > 0 ? (
                  <button
                    type="button"
                    className="button compact secondary"
                    aria-label={`解除 ${server.localAddr} 全部锁定`}
                    disabled={busyKey !== null}
                    onClick={() =>
                      void unlock(
                        server.id,
                        {},
                        `all:${server.id}`,
                        `已解除 ${server.localAddr} 的全部锁定`,
                      )
                    }
                  >
                    <Unlock size={13} />
                    全部解锁
                  </button>
                ) : (
                  <span className="form-note" style={{ margin: 0 }}>
                    无认证锁定
                  </span>
                )}
              </div>
              {server.locks.length > 0 && (
                <div aria-label="锁定列表" style={{ display: "grid", gap: 6 }}>
                  {server.locks.map((lock) => {
                    const remaining = remainingSecs(lock.deadlineMs, nowMs);
                    const expired = remaining <= 0;
                    const soon = !expired && remaining <= LOCK_EXPIRING_SOON_SECS;
                    const scope = lockScopeLabel(lock.scope);
                    const isGlobal = lock.scope === "global";
                    const key = lockKey(server.id, lock);
                    const unlockLabel = isGlobal
                      ? `解除全局锁定（清空 ${server.localAddr} 全部锁定）`
                      : `解锁 ${scope} ${lock.target}`;
                    return (
                      <div
                        key={key}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          flexWrap: "wrap",
                          padding: "6px 8px",
                          border: "1px solid var(--border-soft)",
                          borderRadius: "var(--radius-sm)",
                        }}
                      >
                        <span className="expiry-badge ok">{scope}</span>
                        <code>{lock.target}</code>
                        <span
                          className={`expiry-badge ${
                            expired ? "expired" : soon ? "warn" : "ok"
                          }`}
                        >
                          {expired ? "已到期" : `剩余 ${remaining}s`}
                        </span>
                        {soon && (
                          <span className="form-note" style={{ margin: 0 }}>
                            即将到期
                          </span>
                        )}
                        <button
                          type="button"
                          className="button compact secondary"
                          style={{ marginLeft: "auto" }}
                          aria-label={unlockLabel}
                          disabled={busyKey !== null}
                          onClick={() =>
                            void unlock(
                              server.id,
                              unlockOptionsFor(lock),
                              `lock:${key}`,
                              isGlobal
                                ? "已解除全局锁定并清空全部锁定"
                                : `已解除 ${scope} 锁定 ${lock.target}`,
                            )
                          }
                        >
                          <Unlock size={12} />
                          {isGlobal ? "解除全局锁" : "解锁"}
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          ))
        )}
      </div>
    </Panel>
  );
}
