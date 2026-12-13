import { useMemo } from "react";
import type { PickerState } from "./useFamilyPicker";
import { TokenField } from "./useFamilyPicker";
import type { Family } from "./types";

/**
 * VARIANTE B — "densite totale, accordeons"
 *
 * Tout sur une seule page, categories repliables, familles en grille dense
 * sur plusieurs colonnes. Concu pour voir d'un coup d'oeil l'ensemble de son
 * parc et cocher ce qui saute aux yeux, sans navigation.
 */

const LETTER: Record<string, string> = {
  client: "C", langage: "L", serveur: "S", systeme: "O", web: "W",
  reseau: "R", librairie: "B", agent: "A", bureautique_serveur: "M",
  industriel: "I", autre: "?",
};

function Chip({ family, state }: { family: Family; state: PickerState }) {
  const busy = state.busy === family.key;
  return (
    <button
      type="button"
      className={family.watched ? "chip-w checked" : "chip-w"}
      onClick={() => state.toggle(family)}
      disabled={busy}
      title={`${family.count.toLocaleString("fr-FR")} technos · ${family.vendors.slice(0, 6).join(", ")}`}
    >
      <span className="chip-w-box">{busy ? "…" : family.watched ? "×" : ""}</span>
      <span className="chip-w-label">{family.label}</span>
      <span className="chip-w-count">{family.count > 999 ? Math.round(family.count / 100) / 10 + "k" : family.count}</span>
    </button>
  );
}

export default function VariantB({ state }: { state: PickerState }) {
  const watchedList = useMemo(
    () => state.families.filter((f) => f.watched).sort((a, b) => b.count - a.count),
    [state.families]
  );

  const grouped = useMemo(() => {
    const map: Record<string, Family[]> = {};
    for (const family of state.families) {
      (map[family.category] ||= []).push(family);
    }
    for (const key of Object.keys(map)) {
      map[key].sort((a, b) => Number(b.watched) - Number(a.watched) || b.count - a.count);
    }
    return map;
  }, [state.families]);

  return (
    <div className="b-shell">
      <header className="b-head">
        <div className="b-title">
          <h2>Ce que je surveille</h2>
          <p className="b-summary">
            <strong>{state.watchedCount}</strong> famille{state.watchedCount > 1 ? "s" : ""} sur{" "}
            {state.families.length.toLocaleString("fr-FR")}
            {state.watchedCount > 0 && (
              <>
                {" · "}
                {watchedList.reduce((n, f) => n + f.count, 0).toLocaleString("fr-FR")} technos couvertes
              </>
            )}
          </p>
        </div>
        <div className="b-controls">
          <input
            type="search"
            placeholder="Chercher une famille ou un éditeur"
            value={state.query}
            onChange={(e) => state.setQuery(e.target.value)}
          />
          <TokenField state={state} />
        </div>
      </header>

      {state.error && <p className="error">{state.error}</p>}
      {state.loading && <p className="muted">Chargement…</p>}

      {watchedList.length > 0 && (
        <section className="b-watched">
          <h3>Déjà dans le périmètre</h3>
          <div className="b-watched-list">
            {watchedList.map((family) => (
              <button
                key={family.key}
                className="b-watched-item"
                onClick={() => state.toggle(family)}
                title="Retirer du périmètre"
              >
                <span className="b-watched-x">×</span>
                {family.label}
                <em>{family.count}</em>
              </button>
            ))}
          </div>
        </section>
      )}

      <div className="b-sections">
        {state.categories.map((cat) => {
          const items = grouped[cat.key] ?? [];
          if (!items.length) return null;
          const watched = items.filter((f) => f.watched).length;
          const full = items.length > 0 && watched === items.length;
          return (
            <details key={cat.key} className="b-section" open={watched > 0}>
              <summary className={full ? "full" : undefined}>
                <span className="b-letter">{LETTER[cat.key] ?? "·"}</span>
                <span className="b-cat">{cat.label}</span>
                <span className="b-cat-meta">
                  {items.length} famille{items.length > 1 ? "s" : ""}
                  {watched > 0 && <em> · {watched} cochée{watched > 1 ? "s" : ""}</em>}
                </span>
              </summary>
              <div className="b-grid">
                {items.slice(0, 400).map((family) => (
                  <Chip key={family.key} family={family} state={state} />
                ))}
              </div>
              {items.length > 400 && (
                <p className="muted b-more">
                  + {(items.length - 400).toLocaleString("fr-FR")} autres, affine la recherche
                </p>
              )}
            </details>
          );
        })}
      </div>
    </div>
  );
}
