import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { LedgerEntry, LedgerVerification } from "../api";
import { UntrustedText } from "./UntrustedText";

export type LedgerClient = {
  list: (limit?: number) => Promise<LedgerEntry[]>;
  verify: () => Promise<LedgerVerification>;
};

const defaultClient: LedgerClient = {
  list: (limit) => api.ledgerList(limit),
  verify: () => api.ledgerVerify(),
};

/** 策略记录 / 哈希链账本抽屉（底栏「策略记录」触发器打开）。关闭时返回 null。 */
export function LedgerDrawer({
  open,
  onClose,
  client = defaultClient,
}: {
  open: boolean;
  onClose: () => void;
  client?: LedgerClient;
}) {
  const [entries, setEntries] = useState<LedgerEntry[]>([]);
  const [verification, setVerification] = useState<LedgerVerification | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setEntries(await client.list(50));
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  async function verify() {
    setError("");
    try {
      setVerification(await client.verify());
    } catch (cause) {
      setError(errorText(cause));
    }
  }

  if (!open) return null;

  return (
    <section className="ledger-drawer" aria-label="策略记录与账本">
      <header className="ledger-drawer-head">
        <div>
          <p className="eyebrow">AUDIT LEDGER</p>
          <strong>策略记录与收尾核验</strong>
        </div>
        <div className="ledger-drawer-actions">
          <button className="button compact secondary" onClick={() => void load()} disabled={loading}>
            刷新
          </button>
          <button className="button compact primary" onClick={() => void verify()}>
            校验哈希链
          </button>
          <button className="icon-button" onClick={onClose} aria-label="关闭策略记录">
            ×
          </button>
        </div>
      </header>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      {verification && (
        <p className={`ledger-verify ${verification.ok ? "ok" : "bad"}`}>
          {verification.message}
          {verification.firstInvalidSeq !== null &&
            `（首个异常 seq: ${verification.firstInvalidSeq}）`}
        </p>
      )}
      <div className="ledger-list">
        {entries.map((entry) => (
          <div className="ledger-row" key={entry.seq} data-phase={entry.phase}>
            <div className="ledger-row-head">
              <span>#{entry.seq}</span>
              <code>{entry.op}</code>
              <span className={`ledger-phase phase-${entry.phase.toLowerCase()}`}>
                {entry.phase}
              </span>
              <span className="muted">{entry.actor}</span>
              <span className="muted">{entry.timestamp}</span>
            </div>
            {entry.detail && <UntrustedText text={entry.detail} />}
          </div>
        ))}
        {!loading && entries.length === 0 && <p className="muted">暂无账本记录。</p>}
      </div>
    </section>
  );
}
