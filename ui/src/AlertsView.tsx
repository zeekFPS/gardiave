import { useEffect, useState } from "react";
import { getAlertGroups } from "./api";
import type { AlertGroup } from "./types";

function AlertRow({ group }: { group: AlertGroup }) {
  const [open, setOpen] = useState(group.priority === "P0");
  const fixes = Array.from(new Set(group.cves.flatMap((c) => c.fixed_versions))).slice(0, 3);
  return (
    <article className="alert-row">
      <div className="alert-head" onClick={() => setOpen(!open)}>
        <span className={`prio ${group.priority.toLowerCase()}`}>{group.priority}</span>
        <span className="alert-title">{group.headline}</span>
        {fixes.length > 0 && <span className="alert-fix">corrigé en {fixes.join(" / ")}</span>}
        <span className="alert-date">{group.date}</span>
      </div>
      {open && (
        <ul className="alert-cves">
          {group.cves.map((cve) => (
            <li key={cve.id}>
              <a href={`/cve/${cve.id}`} target="_blank" rel="noreferrer">{cve.id}</a>
              <span>{cve.title}</span>
              <span className="cve-scores">
                {cve.cvss !== null && <span className={cve.cvss >= 9 ? "crit" : ""}>CVSS {cve.cvss}</span>}
                {cve.epss !== null && <> · EPSS {cve.epss.toFixed(3)}</>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}

export function AlertsView() {
  const [groups, setGroups] = useState<AlertGroup[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getAlertGroups()
      .then((d) => setGroups(d.groups))
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="alerts muted">Chargement…</p>;
  if (error) return <p className="alerts error">{error}</p>;
  if (!groups.length) {
    return <p className="alerts muted">Aucune alerte. Rien d'exploitable dans ton périmètre.</p>;
  }

  return (
    <div className="alerts">
      {groups.map((g) => (
        <AlertRow key={`${g.techno}-${g.date}`} group={g} />
      ))}
    </div>
  );
}
