import { useEffect, useState } from "react";
import { getAlertGroups } from "./api";
import type { AlertGroup } from "./types";

const PRIORITY_LABEL: Record<string, string> = { P0: "P0 · immédiat", P1: "P1 · récap", P2: "P2" };

function GroupCard({ group }: { group: AlertGroup }) {
  const [open, setOpen] = useState(false);
  const fixes = Array.from(new Set(group.cves.flatMap((c) => c.fixed_versions))).slice(0, 3);
  return (
    <article className={`card ${group.priority.toLowerCase()}`}>
      <header onClick={() => setOpen(!open)}>
        <span className="badge">{PRIORITY_LABEL[group.priority] ?? group.priority}</span>
        <h3>{group.headline}</h3>
        <span className="date">{group.date}</span>
        <span className="chevron">{open ? "−" : "+"}</span>
      </header>
      {fixes.length > 0 && (
        <p className="fix">
          Correctif : <strong>{fixes.join(", ")}</strong>
        </p>
      )}
      {open && (
        <ul className="cve-list">
          {group.cves.map((cve) => (
            <li key={cve.id}>
              <a href={`/cve/${cve.id}`} target="_blank" rel="noreferrer">
                {cve.id}
              </a>
              <span className="scores">
                {cve.cvss !== null && <span className={`cvss ${cve.cvss >= 9 ? "crit" : ""}`}>CVSS {cve.cvss}</span>}
                {cve.epss !== null && <span className="epss">EPSS {cve.epss.toFixed(3)}</span>}
              </span>
              <p>{cve.title}</p>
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

  if (loading) return <p className="muted">Chargement…</p>;
  if (error) return <p className="error">Erreur : {error}</p>;
  if (!groups.length) return <p className="muted">Aucune alerte pour l'instant.</p>;

  return (
    <div className="alerts">
      {groups.map((g) => (
        <GroupCard key={`${g.techno}-${g.date}`} group={g} />
      ))}
    </div>
  );
}
