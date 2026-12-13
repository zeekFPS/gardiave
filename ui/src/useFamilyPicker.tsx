import { useEffect, useState } from "react";
import { getFamilies, getInventory, getToken, setToken, toggleFamily } from "./api";
import type { Family } from "./types";

/**
 * Selection des familles a surveiller. Logique partagee par les deux
 * variantes d'interface (A et B) : seule la presentation change.
 */
export function useFamilyPicker() {
  const [families, setFamilies] = useState<Family[]>([]);
  const [categories, setCategories] = useState<{ key: string; label: string; description: string; count: number }[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [token, setTokenInput] = useState(getToken());
  const [busy, setBusy] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    getFamilies(query)
      .then((page) => {
        setFamilies(page.families);
        setCategories(page.categories);
        setError("");
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    const handle = setTimeout(load, 200);
    return () => clearTimeout(handle);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  const toggle = async (family: Family) => {
    setBusy(family.key);
    setError("");
    try {
      setToken(token);
      const res = await toggleFamily(family.key, !family.watched);
      setFamilies((prev) =>
        prev.map((f) => (f.key === family.key ? { ...f, watched: res.watched } : f))
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  // Le compteur vient de l'inventaire reel, pas de la page courante : la grille
  // est paginee, donc sommer les familles chargees donne un chiffre faux.
  const [watchedCount, setWatchedCount] = useState(0);
  useEffect(() => {
    getInventory()
      .then((inv) => setWatchedCount(inv.technos.length))
      .catch(() => setWatchedCount(0));
  }, []);

  return {
    families, categories, query, setQuery, loading, error,
    token, setTokenInput, busy, toggle, watchedCount, reload: load,
  };
}

export type PickerState = ReturnType<typeof useFamilyPicker>;

/** Champ mot de passe partage : l'ecriture est protegee cote serveur. */
export function TokenField({ state }: { state: PickerState }) {
  return (
    <label className="token-field">
      <span>Mot de passe administrateur</span>
      <input
        type="password"
        value={state.token}
        placeholder="requis pour cocher"
        onChange={(e) => state.setTokenInput(e.target.value)}
        autoComplete="current-password"
      />
    </label>
  );
}
