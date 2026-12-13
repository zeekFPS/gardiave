import { useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { searchTechnos } from "./api";
import type { Techno } from "./types";

interface Props {
  watched: string[];
  onToggle: (label: string) => void;
}

const ROW_HEIGHT = 38;
const PAGE = 100;

/**
 * Combobox virtualisee : le catalogue fait 34 226 couples, on ne rend que la
 * fenetre visible (TanStack Virtual). La recherche interroge le serveur
 * (debounce 250 ms) au lieu de charger tout le catalogue dans le navigateur.
 */
export function TechnoCombobox({ watched, onToggle }: Props) {
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Techno[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(true);
  const parentRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handle = setTimeout(() => {
      setLoading(true);
      setError("");
      searchTechnos(query, PAGE, 0)
        .then((page) => {
          setItems(page.items);
          setTotal(page.total);
        })
        .catch((e: Error) => setError(e.message))
        .finally(() => setLoading(false));
    }, 250);
    return () => clearTimeout(handle);
  }, [query]);

  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 8,
  });

  const loadMore = async () => {
    if (loading || items.length >= total) return;
    setLoading(true);
    try {
      const page = await searchTechnos(query, PAGE, items.length);
      setItems((prev) => [...prev, ...page.items]);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  };
  // Chargement pagine au fil du scroll : on ne charge que ce qu'on approche.
  const virtualItems = virtualizer.getVirtualItems();
  const lastVisible = virtualItems[virtualItems.length - 1];
  useEffect(() => {
    if (!lastVisible) return;
    if (lastVisible.index >= items.length - 15 && items.length < total) void loadMore();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastVisible?.index, items.length, total]);

  return (
    <div className="combobox">
      <input
        type="search"
        placeholder="Chercher une techno (php, nginx, teamviewer…)"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onFocus={() => setOpen(true)}
        aria-label="Rechercher une techno"
      />
      <div className="combobox-meta">
        {loading ? "recherche…" : `${total.toLocaleString("fr-FR")} résultat(s)`}
        {error && <span className="error"> · {error}</span>}
      </div>
      {open && (
        <div className="combobox-list" ref={parentRef}>
          <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualItems.map((row) => {
              const techno = items[row.index];
              if (!techno) return null;
              // Par defaut on coche le VENDOR (option A) : c'est ce qui attrape une
              // CVE rattachee a n'importe lequel de ses produits, comme TeamViewer
              // (full_client, host, quick_support...). Le bouton "ce produit"
              // restreint a un seul couple vendor:produit.
              const label = `${techno.vendor}:${techno.product}`;
              const checked = watched.includes(techno.vendor);
              return (
                <label
                  key={techno.id}
                  className="combobox-row"
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: row.size,
                    transform: `translateY(${row.start}px)`,
                  }}
                >
                  <input type="checkbox" checked={checked} onChange={() => onToggle(techno.vendor)} />
                  <span className="vendor">{techno.vendor}</span>
                  <span className="product">{techno.product}</span>
                  <button
                    type="button"
                    className="vendor-all"
                    title={`Surveiller uniquement ${label}`}
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      onToggle(label);
                    }}
                  >
                    ce produit
                  </button>
                  <span className="sources">{techno.sources}</span>
                </label>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
