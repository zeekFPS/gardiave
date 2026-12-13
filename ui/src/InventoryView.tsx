import { useEffect, useState } from "react";
import { getChannels, getInventory, saveInventory, setToken, testNotification } from "./api";
import type { ChannelInfo } from "./types";
import { TechnoCombobox } from "./TechnoCombobox";

export function InventoryView() {
  const [watched, setWatched] = useState<string[]>([]);
  const [channels, setChannels] = useState<ChannelInfo | null>(null);
  const [token, setTokenInput] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    getInventory()
      .then((d) => setWatched(d.technos))
      .catch((e: Error) => setError(e.message));
    getChannels()
      .then(setChannels)
      .catch(() => setChannels(null));
  }, []);

  const toggle = (label: string) => {
    setWatched((prev) => (prev.includes(label) ? prev.filter((x) => x !== label) : [...prev, label]));
  };

  const save = async () => {
    setSaving(true);
    setError("");
    setMessage("");
    try {
      setToken(token);
      const res = await saveInventory(watched);
      setMessage(`${res.saved} techno(s) enregistrée(s).`);
      if (res.rejected.length) setError(`rejetées : ${res.rejected.join(", ")}`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const sendTest = async () => {
    setError("");
    setMessage("");
    try {
      setToken(token);
      const res = await testNotification();
      setMessage(res.receipts.map((r) => `${r.channel} : ${r.ok ? "ok" : "échec"} (${r.detail})`).join(" · "));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <div className="inventory">
      <section className="panel">
        <h2>Technos surveillées ({watched.length})</h2>
        <div className="chips">
          {watched.length === 0 && <span className="muted">Rien n'est coché pour l'instant.</span>}
          {watched.map((label) => (
            <button key={label} className="chip" onClick={() => toggle(label)} title="Retirer">
              {label} ×
            </button>
          ))}
        </div>
      </section>

      <section className="panel">
        <TechnoCombobox watched={watched} onToggle={toggle} />
      </section>

      <section className="panel">
        <h2>Sauvegarde</h2>
        <label className="field">
          Mot de passe administrateur
          <input
            type="password"
            value={token}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="X-Admin-Token"
            autoComplete="current-password"
          />
        </label>
        <div className="actions">
          <button onClick={save} disabled={saving}>
            {saving ? "Sauvegarde…" : "Enregistrer l'inventaire"}
          </button>
          <button className="ghost" onClick={sendTest}>
            Envoyer un message de test
          </button>
        </div>
        {message && <p className="ok">{message}</p>}
        {error && <p className="error">Erreur : {error}</p>}
        {channels && (
          <p className="muted">
            Canaux configurés : <strong>{channels.configured}</strong>
            {channels.channels.length > 0 && ` — ${channels.channels.map((c) => c.name).join(", ")}`}
          </p>
        )}
      </section>
    </div>
  );
}
