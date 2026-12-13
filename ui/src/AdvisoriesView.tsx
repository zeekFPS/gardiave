import { useEffect, useState } from "react";
import { getAdvisories, refreshAdvisories } from "./api";
import type { Advisory } from "./api";
import { useTokenGate } from "./useTokenGate";

/** Les flux melangent RFC 822 (`Wed, 28 Oct 2026`) et ISO : on normalise. */
function formatDate(raw: string | null): string {
  if (!raw) return "—";
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw.slice(0, 16);
  return parsed.toLocaleDateString("fr-FR", { day: "2-digit", month: "short", year: "numeric" });
}

export function AdvisoriesView() {
  const { tokenOk, tokenField } = useTokenGate();
  const [items, setItems] = useState<Advisory[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(true);

  const load = () =>
    getAdvisories()
      .then((d) => setItems(d.items))
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));

  useEffect(() => {
    load();
  }, []);

  const refresh = async () => {
    setNote("rafraîchissement…");
    try {
      const res = await refreshAdvisories();
      const total = Object.values(res.totals).reduce((a, b) => a + b, 0);
      setNote(`${total} avis récupérés`);
      await load();
    } catch (e) {
      setError((e as Error).message);
      setNote("");
    }
  };

  return (
    <div className="advisories">
      <header className="page-head">
        <div>
          <h2>Avis éditeurs</h2>
          <p>
            Les bulletins publiés avant l'attribution d'un CVE. C'est ce flux qui attrape les
            failles comme la TeamViewer du 7 décembre, absente du NVD.
          </p>
        </div>
        <div className="page-actions">
          {tokenField}
          <button onClick={refresh} disabled={!tokenOk}>Rafraîchir les flux</button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}
      {note && <p className="ok">{note}</p>}
      {loading && <p className="muted">Chargement…</p>}

      {!loading && items.length === 0 && (
        <p className="muted">
          Aucun avis pour l'instant. Lance « Rafraîchir les flux » pour la première récupération.
        </p>
      )}

      <ul className="advisory-list">
        {items.map((item) => (
          <li key={item.id}>
            <span className="advisory-source">{item.source}</span>
            <a href={item.url} target="_blank" rel="noreferrer">{item.title}</a>
            <span className="mono muted">{formatDate(item.published)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
