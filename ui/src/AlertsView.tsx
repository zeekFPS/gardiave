import { useEffect, useState } from "react";
import { getAlertGroups } from "./api";
import type { AlertGroup } from "./types";

function AlertRow({ group }: { group: AlertGroup }) {
  const [open, setOpen] = useState(true);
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

  const p0 = groups.filter((g) => g.priority === "P0").length;
  const p1 = groups.filter((g) => g.priority === "P1").length;
  const cveCount = groups.reduce((n, g) => n + g.cves.length, 0);

  return (
    <div className="alerts">
      <div className="alerts-summary">
        <div className="sum-item">
          <strong>{cveCount}</strong>
          <span>failles surveillées</span>
          <em>dans ton périmètre, fenêtre de 30 jours</em>
        </div>
        <div className="sum-item p0">
          <strong>{p0}</strong>
          <span>familles en P0</span>
          <em>exploitées ou CVSS 10</em>
        </div>
        <div className="sum-item p1">
          <strong>{p1}</strong>
          <span>familles en P1</span>
          <em>critiques, sans exploitation connue</em>
        </div>
        <div className="sum-item">
          <strong>{groups.length}</strong>
          <span>messages à envoyer</span>
          <em>une vague éditeur = un message</em>
        </div>
      </div>
      {groups.map((g) => (
        <AlertRow key={`${g.techno}-${g.date}`} group={g} />
      ))}
      <p className="alert-foot">
        Les CVE plus anciennes que 30 jours ne sont volontairement pas listées, sauf si
        elles entrent au catalogue CISA KEV : c'est ce qui évite les 132 alertes par jour.
      </p>
    </div>
  );
}
