import { useState } from "react";
import { AdvisoriesView } from "./AdvisoriesView";
import { AlertsView } from "./AlertsView";
import { ChannelsView } from "./ChannelsView";
import { CveView } from "./CveView";
import { CycleView } from "./CycleView";
import { ImportView } from "./ImportView";
import { RunsView } from "./RunsView";
import { TrackingView } from "./TrackingView";
import VariantB from "./VariantB";
import { useFamilyPicker } from "./useFamilyPicker";

/**
 * Quatre sections, pas huit onglets.
 *
 * Huit entrees de menu se lisent mal et se cliquent au hasard. On regroupe par
 * la question que se pose l'utilisateur :
 *   Alertes   ce qui est tombe
 *   Perimetre ce que je surveille       (familles | import)
 *   Reglages  comment ca tourne         (canaux | cycle)
 *   Journal   ce qui s'est passe        (suivi | avis | historique)
 */
type Section = "alerts" | "scope" | "settings" | "journal";
type ScopeTab = "families" | "import";
type SettingsTab = "channels" | "cycle";
type JournalTab = "tracking" | "advisories" | "runs";

const SECTIONS: { id: Section; label: string }[] = [
  { id: "alerts", label: "Alertes" },
  { id: "scope", label: "Périmètre" },
  { id: "settings", label: "Réglages" },
  { id: "journal", label: "Journal" },
];

function cveFromPath(): string | null {
  const match = window.location.pathname.match(/^\/cve\/(CVE-\d{4}-\d+)$/i);
  return match ? match[1].toUpperCase() : null;
}

function SubTabs<T extends string>({
  items,
  value,
  onChange,
}: {
  items: { id: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
}) {
  return (
    <div className="subtabs">
      {items.map((item) => (
        <button
          key={item.id}
          className={value === item.id ? "subtab on" : "subtab"}
          onClick={() => onChange(item.id)}
        >
          {item.label}
        </button>
      ))}
    </div>
  );
}

export default function App() {
  const [section, setSection] = useState<Section>("scope");
  const [scopeTab, setScopeTab] = useState<ScopeTab>("families");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("channels");
  const [journalTab, setJournalTab] = useState<JournalTab>("tracking");
  const [cveId] = useState(cveFromPath);
  const picker = useFamilyPicker();

  if (cveId) {
    return (
      <div className="app">
        <header className="topbar">
          <a className="brand-link" href="/">
            <span className="caret">&gt;</span>gardiave
          </a>
        </header>
        <main>
          <CveView cveId={cveId} />
        </main>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand-link" href="/">
          <span className="caret">&gt;</span>gardiave
        </a>
        <nav className="mainnav">
          {SECTIONS.map((s) => (
            <button
              key={s.id}
              className={section === s.id ? "tab active" : "tab"}
              onClick={() => setSection(s.id)}
            >
              {s.label}
            </button>
          ))}
        </nav>
        <div className="topbar-right">
          <a className="export-link" href="/export.md" title="Rapport Markdown">.md</a>
          <a className="export-link" href="/export.pdf" title="Rapport PDF">.pdf</a>
          <span className="scope-badge">
            {picker.watchedCount > 0
              ? `${picker.watchedCount} famille${picker.watchedCount > 1 ? "s" : ""}`
              : "périmètre vide"}
          </span>
        </div>
      </header>

      <main>
        {section === "alerts" && <AlertsView />}

        {section === "scope" && (
          <>
            <div className="subtabs-bar">
              <SubTabs
                value={scopeTab}
                onChange={setScopeTab}
                items={[
                  { id: "families", label: "Familles" },
                  { id: "import", label: "Importer un manifeste" },
                ]}
              />
            </div>
            {scopeTab === "families" && <VariantB state={picker} />}
            {scopeTab === "import" && <ImportView />}
          </>
        )}

        {section === "settings" && (
          <>
            <div className="subtabs-bar">
              <SubTabs
                value={settingsTab}
                onChange={setSettingsTab}
                items={[
                  { id: "channels", label: "Canaux" },
                  { id: "cycle", label: "Fréquence" },
                ]}
              />
            </div>
            {settingsTab === "channels" && <ChannelsView />}
            {settingsTab === "cycle" && <CycleView />}
          </>
        )}

        {section === "journal" && (
          <>
            <div className="subtabs-bar">
              <SubTabs
                value={journalTab}
                onChange={setJournalTab}
                items={[
                  { id: "tracking", label: "Suivi" },
                  { id: "advisories", label: "Avis éditeurs" },
                  { id: "runs", label: "Historique" },
                ]}
              />
            </div>
            {journalTab === "tracking" && <TrackingView />}
            {journalTab === "advisories" && <AdvisoriesView />}
            {journalTab === "runs" && <RunsView />}
          </>
        )}
      </main>
    </div>
  );
}
