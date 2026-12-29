import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { DefenseProfileView } from "../api";

/** 概览与画像：展示 P2 防御画像摘要，支持 T0 刷新（需已建立会话）。 */
export function ProfileSummary({
  shellId,
  sessionId,
  active = true,
}: {
  shellId: string;
  sessionId: string | null;
  active?: boolean;
}) {
  const [profile, setProfile] = useState<DefenseProfileView | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setProfile(await api.profileGet(shellId));
    } catch (cause) {
      setError(errorText(cause));
    }
  }, [shellId]);

  useEffect(() => {
    if (active) void load();
  }, [active, load]);

  async function refresh() {
    if (!sessionId || busy) return;
    setBusy(true);
    setError("");
    try {
      setProfile(await api.profileProbe(sessionId, "T0"));
    } catch (cause) {
      setError(errorText(cause));
    } finally {
      setBusy(false);
    }
  }

  const defenses = profile?.profile.defenses;
  return (
    <section className="profile-summary" aria-label="防御画像">
      <div className="profile-summary-head">
        <div>
          <p className="eyebrow">DEFENSE PROFILE</p>
          <strong>防御画像</strong>
        </div>
        <button
          className="button compact secondary"
          onClick={() => void refresh()}
          disabled={!sessionId || busy}
          title={sessionId ? "刷新 T0 画像" : "连接目标后可刷新"}
        >
          {busy ? "采集中…" : "刷新 T0"}
        </button>
      </div>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      {!profile ? (
        <p className="muted">尚未采集防御画像（L2/L3 操作会被策略网关收紧为人工审批）。</p>
      ) : (
        <>
          <div className="profile-badges">
            <span className={`profile-badge ${profile.fresh ? "ok" : "bad"}`}>
              {profile.fresh ? "新鲜" : "已过期"}
            </span>
            <span className="profile-badge">Tier {profile.profile.tier}</span>
            <span className="profile-badge">欺骗分 {profile.profile.deceptionScore}</span>
            {defenses?.raspDetected && <span className="profile-badge bad">RASP</span>}
            {defenses?.execHooked && <span className="profile-badge bad">exec 锁定</span>}
            {defenses?.readonlyRoot && <span className="profile-badge bad">只读根</span>}
            {defenses?.unknownDefenseDetected && (
              <span className="profile-badge warn">未知防御</span>
            )}
          </div>
          <p className="profile-hash muted">
            哈希 {profile.profileHash.slice(0, 16)} · 过期 {profile.expiresAt}
          </p>
        </>
      )}
    </section>
  );
}
