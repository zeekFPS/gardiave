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

type Tab = "alerts" | "watch" | "tracking" | "channels" | "cycle" | "import" | "advisories" | "runs";

const TABS: { id: Tab; label: string }[] = [
  { id: "alerts", label: "alertes" },
  { id: "watch", label: "périmètre" },
  { id: "tracking", label: "suivi" },
  { id: "channels", label: "canaux" },
  { id: "cycle", label: "cycle" },
  { id: "import", label: "import" },
  { id: "advisories", label: "avis" },
  { id: "runs", label: "historique" },
];

function cveFromPath(): string | null {
  const match = window.location.pathname.match(/^\/cve\/(CVE-\d{4}-\d+)$/i);
  return match ? match[1].toUpperCase() : null;
}

export default function App() {
  const [tab, setTab] = useState<Tab>("watch");
  const [cveId] = useState(cveFromPath);
  const picker = useFamilyPicker();

  if (cveId) {
    return (
      <div className="app">
        <header className="topbar">
          <h1><span className="caret">&gt;</span>gardiave</h1>
        </header>
        <main><CveView cveId={cveId} /></main>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <h1>
          <span className="caret">&gt;</span>gardiave
        </h1>
        <nav>
          {TABS.map((t) => (
            <button
              key={t.id}
              className={tab === t.id ? "tab active" : "tab"}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className="variant-switch">
          <a className="export-link" href="/export.md">.md</a>
          <a className="export-link" href="/export.pdf">.pdf</a>
          <span>{picker.watchedCount > 0 ? `${picker.watchedCount} famille${picker.watchedCount > 1 ? "s" : ""}` : "périmètre vide"}</span>
        </div>
      </header>
      <main>
        {tab === "alerts" && <AlertsView />}
        {tab === "watch" && <VariantB state={picker} />}
        {tab === "tracking" && <TrackingView />}
        {tab === "channels" && <ChannelsView />}
        {tab === "cycle" && <CycleView />}
        {tab === "import" && <ImportView />}
        {tab === "advisories" && <AdvisoriesView />}
        {tab === "runs" && <RunsView />}
      </main>
    </div>
  );
}
