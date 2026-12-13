import { useEffect, useState } from "react";
import type { CveDetail } from "./types";

const API = "";

export function CveView({ cveId }: { cveId: string }) {
  const [cve, setCve] = useState<CveDetail | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    fetch(`${API}/api/cve/${cveId}`)
      .then(async (res) => {
        if (!res.ok) throw new Error(res.status === 404 ? "CVE inconnue" : `HTTP ${res.status}`);
        return res.json();
      })
      .then(setCve)
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, [cveId]);

  if (loading) return <p className="cve-page muted">Chargement…</p>;
  if (error) return <p className="cve-page error">{error}</p>;
  if (!cve) return null;

  const versions: string[] = [];
  try {
    const affected = cve.affected_json ? JSON.parse(cve.affected_json) : [];
    for (const entry of affected) {
      for (const v of entry.versions || []) {
        const label = `${entry.product}${v.lessThan ? ` < ${v.lessThan}` : ""}`;
        if (!versions.includes(label)) versions.push(label);
      }
    }
  } catch {
    /* champ illisible : on n'affiche pas de versions */
  }

  return (
    <div className="cve-page">
      <header>
        <a href="/" className="back">← retour</a>
        <h2 className="mono">{cve.id}</h2>
        <span className={cve.severity === "CRITICAL" ? "sev crit" : "sev"}>{cve.severity ?? "—"}</span>
      </header>

      <div className="cve-grid">
        <div>
          <dl className="cve-meta">
            <dt>CVSS</dt><dd className="mono">{cve.cvss ?? "non évalué"}</dd>
            <dt>EPSS</dt><dd className="mono">{cve.epss !== null ? cve.epss.toFixed(4) : "non évalué"}</dd>
            <dt>Publiée</dt><dd className="mono">{(cve.published ?? "").slice(0, 10) || "—"}</dd>
            <dt>KEV</dt><dd>{cve.kev ? "exploitée dans la nature" : "non listée"}</dd>
          </dl>
          {cve.title && <h3>{cve.title}</h3>}
          <p className="cve-desc">{cve.description ?? "Pas de description en base."}</p>
        </div>

        <aside>
          <h4>Versions affectées</h4>
          {versions.length ? (
            <ul className="version-list">
              {versions.slice(0, 20).map((v) => <li key={v} className="mono">{v}</li>)}
            </ul>
          ) : (
            <p className="muted">Pas de plage de versions dans l'enregistrement.</p>
          )}
          <h4>Sources</h4>
          <ul className="source-list">
            <li><a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" rel="noreferrer">NVD</a></li>
            <li><a href={`https://www.cve.org/CVERecord?id=${cve.id}`} target="_blank" rel="noreferrer">CVE.org</a></li>
            {cve.kev && <li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">CISA KEV</a></li>}
          </ul>
          <h4>Produits concernés</h4>
          <ul className="source-list">
            {cve.products.slice(0, 15).map((p) => (
              <li key={`${p.vendor_n}-${p.product_n}`} className="mono">{p.vendor_n}:{p.product_n}</li>
            ))}
          </ul>
        </aside>
      </div>
    </div>
  );
}
