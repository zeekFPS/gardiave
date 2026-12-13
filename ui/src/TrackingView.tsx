import { useEffect, useState } from "react";
import { getTracking, setAlertStatus } from "./api";
import type { TrackingInfo } from "./api";
import { useTokenGate } from "./useTokenGate";

const PRIO_CLASS: Record<string, string> = { P0: "p0", P1: "p1", P2: "p2" };

export function TrackingView() {
  const { tokenOk, tokenField } = useTokenGate();
  const [info, setInfo] = useState<TrackingInfo | null>(null);
  const [error, setError] = useState("");

  const load = () =>
    getTracking()
      .then(setInfo)
      .catch((e: Error) => setError(e.message));

  useEffect(() => {
    load();
  }, []);

  const change = async (cveId: string, status: string) => {
    try {
      await setAlertStatus(cveId, status);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <div className="tracking">
      <header className="page-head">
        <div>
          <h2>Suivi des alertes</h2>
          <p>Ce qui reste ouvert, et qui l'a traité. Une faille patchée ne réapparaît pas.</p>
        </div>
        {tokenField}
      </header>
      {error && <p className="error">{error}</p>}

      {info && (
        <div className="counters">
          {info.statuses.map((s) => (
            <div key={s.key} className={`counter ${s.key}`}>
              <strong>{info.counts[s.key] ?? 0}</strong>
              <span>{s.label}</span>
              <em>{s.description}</em>
            </div>
          ))}
        </div>
      )}

      <table className="tracking-table">
        <thead>
          <tr>
            <th>Prio</th>
            <th>CVE</th>
            <th>CVSS</th>
            <th>Publiée</th>
            <th>Statut</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {info?.backlog.map((row) => (
            <tr key={row.cve_id}>
              <td><span className={`prio ${PRIO_CLASS[row.priority] ?? ""}`}>{row.priority}</span></td>
              <td><a href={`/cve/${row.cve_id}`}>{row.cve_id}</a></td>
              <td className="mono">{row.cvss ?? "—"}</td>
              <td className="mono">{(row.published ?? "").slice(0, 10) || "—"}</td>
              <td className="mono">{row.status}</td>
              <td className="actions-cell">
                <button disabled={!tokenOk} onClick={() => change(row.cve_id, "en_cours")}>en cours</button>
                <button disabled={!tokenOk} onClick={() => change(row.cve_id, "patchee")}>patchée</button>
                <button disabled={!tokenOk} className="ghost" onClick={() => change(row.cve_id, "ignoree")}>
                  ignorer
                </button>
              </td>
            </tr>
          ))}
          {info && info.backlog.length === 0 && (
            <tr><td colSpan={6} className="muted">Rien d'ouvert. Tout est traité.</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
