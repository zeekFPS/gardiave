import { useEffect, useState } from "react";
import { getRuns } from "./api";
import type { RunRow } from "./types";

export function RunsView() {
  const [runs, setRuns] = useState<RunRow[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getRuns()
      .then((d) => setRuns(d.items))
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="muted">Chargement…</p>;
  if (error) return <p className="error">Erreur : {error}</p>;
  if (!runs.length) return <p className="muted">Aucun cycle enregistré pour l'instant.</p>;

  return (
    <table className="runs">
      <thead>
        <tr>
          <th>Début</th>
          <th>Candidats</th>
          <th>P0</th>
          <th>P1</th>
          <th>Créées</th>
          <th>Groupes</th>
          <th>Poussées</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => {
          const s = run.stats as Record<string, number>;
          return (
            <tr key={run.id}>
              <td>{run.started_at ? new Date(run.started_at).toLocaleString("fr-FR") : "—"}</td>
              <td>{s.candidates ?? "—"}</td>
              <td>{s.P0 ?? "—"}</td>
              <td>{s.P1 ?? "—"}</td>
              <td>{s.created ?? "—"}</td>
              <td>{s.groups ?? "—"}</td>
              <td>{s.pushed ?? "—"}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
