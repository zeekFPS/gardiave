import { useState } from "react";
import { detectInventory, importInventory } from "./api";
import { useTokenGate } from "./useTokenGate";

const FORMATS = ["requirements.txt", "package.json", "composer.json", "go.mod", "Gemfile", "inventaire.csv"];

interface Detection {
  file: string;
  ecosystem: string;
  packages: string[];
  families: string[];
  count: number;
  error?: string;
}

export function ImportView() {
  const { tokenOk, tokenField } = useTokenGate();
  const [filename, setFilename] = useState("requirements.txt");
  const [content, setContent] = useState("");
  const [result, setResult] = useState<Detection | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const detectNow = async () => {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      setResult(await detectInventory(filename, content));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const importNow = async () => {
    setBusy(true);
    setError("");
    try {
      const res = await importInventory(filename, content);
      setMessage(`${res.imported} famille(s) ajoutée(s) au périmètre, ${res.inventory_size} technos surveillées au total.`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const onFile = async (file: File) => {
    setFilename(file.name);
    setContent(await file.text());
    setResult(null);
  };

  return (
    <div className="import">
      <header className="page-head">
        <div>
          <h2>Importer l'inventaire réel</h2>
          <p>
            Colle un manifeste de dépendances : Gardiave en extrait les familles à surveiller.
            Ce qui n'est pas reconnu est listé, pas jeté.
          </p>
        </div>
        {tokenField}
      </header>

      <div className="row-inline wrap">
        <label className="file-btn">
          Choisir un fichier
          <input
            type="file"
            accept=".txt,.json,.mod,.csv,.lock,Gemfile"
            onChange={(e) => e.target.files?.[0] && onFile(e.target.files[0])}
          />
        </label>
        <select value={filename} onChange={(e) => setFilename(e.target.value)}>
          {FORMATS.map((f) => <option key={f} value={f}>{f}</option>)}
        </select>
        <button onClick={detectNow} disabled={!tokenOk || busy || !content.trim()}>
          Analyser
        </button>
        <button
          className="ghost"
          onClick={importNow}
          disabled={!tokenOk || busy || !result || result.families.length === 0}
        >
          Ajouter au périmètre
        </button>
      </div>

      <textarea
        className="manifest"
        placeholder={"colle ici le contenu du manifeste, ou choisis un fichier\n\nExemple :\ndjango==4.2.1\nrequests>=2.31\npsycopg2-binary==2.9.9"}
        value={content}
        onChange={(e) => {
          setContent(e.target.value);
          setResult(null);
        }}
      />

      {error && <p className="error">{error}</p>}
      {message && <p className="ok">{message}</p>}

      {result && (
        <section className="panel-2">
          <h3>
            {result.ecosystem} · {result.count} paquet(s) détecté(s)
          </h3>
          {result.error && <p className="error">{result.error}</p>}
          <div className="chips">
            {result.packages.map((p) => <span key={p} className="chip-ro">{p}</span>)}
          </div>
          {result.families.length > 0 && (
            <>
              <h4>Familles qui seront surveillées</h4>
              <div className="chips">
                {result.families.map((f) => <span key={f} className="chip-ro on">{f}</span>)}
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}
