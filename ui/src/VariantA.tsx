import { useMemo, useState } from "react";
import type { PickerState } from "./useFamilyPicker";
import { TokenField } from "./useFamilyPicker";
import type { Family } from "./types";

/**
 * VARIANTE A — "colonne par categorie"
 *
 * Une barre laterale fixe avec les 11 categories et leur compteur, une seule
 * categorie affichee a la fois, la liste en pleine largeur avec des lignes
 * denses. Concu pour balayer un domaine entier quand on ne sait pas encore
 * ce qu'on utilise ("montre-moi tout ce qui est serveur").
 */

const LETTER: Record<string, string> = {
  client: "C", langage: "L", serveur: "S", systeme: "O", web: "W",
  reseau: "R", librairie: "B", agent: "A", bureautique_serveur: "M",
  industriel: "I", autre: "?",
};

function Row({ family, state }: { family: Family; state: PickerState }) {
  const busy = state.busy === family.key;
  return (
    <li className={family.watched ? "row checked" : "row"}>
      <button
        type="button"
        className="check"
        aria-pressed={family.watched}
        aria-label={`${family.watched ? "Ne plus surveiller" : "Surveiller"} ${family.label}`}
        onClick={() => state.toggle(family)}
        disabled={busy}
      >
        {busy ? "…" : family.watched ? "×" : ""}
      </button>
      <div className="row-main">
        <span className="row-label">{family.label}</span>
        <span className="row-vendors">{family.vendors.slice(0, 3).join(", ")}</span>
      </div>
      <span className="row-count">{family.count.toLocaleString("fr-FR")}</span>
    </li>
  );
}

export default function VariantA({ state }: { state: PickerState }) {
  const [active, setActive] = useState<string>("langage");

  const byCategory = useMemo(() => {
    const map: Record<string, Family[]> = {};
    for (const family of state.families) {
      (map[family.category] ||= []).push(family);
    }
    return map;
  }, [state.families]);

  const list = byCategory[active] ?? [];

  return (
    <div className="a-shell">
      <aside className="a-rail">
        <div className="a-rail-head">
          <h2>Catégories</h2>
          <p>{state.families.length.toLocaleString("fr-FR")} familles</p>
        </div>
        <nav>
          {state.categories.map((cat) => (
            <button
              key={cat.key}
              className={active === cat.key ? "a-cat active" : "a-cat"}
              onClick={() => setActive(cat.key)}
            >
              <span className="a-cat-letter">{LETTER[cat.key] ?? "·"}</span>
              <span className="a-cat-label">{cat.label}</span>
              <span className="a-cat-count">
                {(byCategory[cat.key]?.length ?? 0).toLocaleString("fr-FR")}
              </span>
            </button>
          ))}
        </nav>
      </aside>

      <section className="a-main">
        <header className="a-main-head">
          <div>
            <h2>{state.categories.find((c) => c.key === active)?.label ?? active}</h2>
            <p>{state.categories.find((c) => c.key === active)?.description}</p>
          </div>
          <TokenField state={state} />
        </header>

        <div className="a-toolbar">
          <input
            type="search"
            placeholder="Filtrer dans cette catégorie"
            value={state.query}
            onChange={(e) => state.setQuery(e.target.value)}
          />
          <span className="a-stat">
            {list.length} famille{list.length > 1 ? "s" : ""}
          </span>
          <span className="a-stat ok">{state.watchedCount} surveillée{state.watchedCount > 1 ? "s" : ""}</span>
        </div>

        {state.error && <p className="error">{state.error}</p>}

        {state.loading ? (
          <p className="muted">Chargement…</p>
        ) : (
          <ul className="a-list">
            {list.map((family) => (
              <Row key={family.key} family={family} state={state} />
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
