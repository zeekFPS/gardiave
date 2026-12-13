import { useEffect, useState } from "react";
import { getCycle, runCycleNow, setSchedule } from "./api";
import type { CycleStatus } from "./api";
import { useTokenGate } from "./useTokenGate";

export function CycleView() {
  const { tokenOk, tokenField } = useTokenGate();
  const [status, setStatus] = useState<CycleStatus | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const load = () =>
    getCycle()
      .then(setStatus)
      .catch((e: Error) => setError(e.message));

  useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  const run = async () => {
    setBusy(true);
    setNote("");
    setError("");
    try {
      await runCycleNow();
      setNote("cycle lancé en tâche de fond");
      setTimeout(load, 2500);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const changeSchedule = async (key: string) => {
    setError("");
    try {
      const res = await setSchedule(key);
      setNote(res.rescheduled ? "fréquence appliquée à chaud" : "enregistrée, sera lue au prochain démarrage");
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const stats = status?.last_run?.stats as Record<string, unknown> | undefined;

  return (
    <div className="cycle">
      <header className="page-head">
        <div>
          <h2>Cycle de collecte</h2>
          <p>Rien ne tourne la nuit ni le week-end, même en fréquence rapide.</p>
        </div>
        {tokenField}
      </header>
      {error && <p className="error">{error}</p>}
      {note && <p className="ok">{note}</p>}

      <section className="panel-2">
        <h3>Lancer maintenant</h3>
        <p className="muted">
          Télécharge le feed NVD récent puis évalue le périmètre. Prend une dizaine de secondes.
        </p>
        <div className="row-inline">
          <button onClick={run} disabled={!tokenOk || busy || status?.running}>
            {status?.running ? "cycle en cours…" : busy ? "lancement…" : "Lancer un cycle"}
          </button>
          {status?.last_run && (
            <span className="muted mono">
              dernier : {new Date(status.last_run.started_at).toLocaleString("fr-FR")}
              {stats ? ` · ${stats.candidates ?? "?"} candidats · ${stats.groups ?? 0} groupe(s)` : ""}
            </span>
          )}
        </div>
      </section>

      <section className="panel-2">
        <h3>Fréquence</h3>
        <div className="schedule-grid">
          {status?.schedules.map((s) => (
            <button
              key={s.key}
              className={status.schedule === s.key ? "schedule on" : "schedule"}
              disabled={!tokenOk}
              onClick={() => changeSchedule(s.key)}
            >
              {s.label}
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
