import { useState } from "react";
import { AlertsView } from "./AlertsView";
import { RunsView } from "./RunsView";
import VariantB from "./VariantB";
import { useFamilyPicker } from "./useFamilyPicker";

type Tab = "alerts" | "watch" | "runs";

const TABS: { id: Tab; label: string }[] = [
  { id: "alerts", label: "alertes" },
  { id: "watch", label: "périmètre" },
  { id: "runs", label: "historique" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("watch");
  const picker = useFamilyPicker();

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
          <span>{picker.watchedCount > 0 ? `${picker.watchedCount} famille${picker.watchedCount > 1 ? "s" : ""} cochée${picker.watchedCount > 1 ? "s" : ""}` : "périmètre vide"}</span>
        </div>
      </header>
      <main>
        {tab === "alerts" && <AlertsView />}
        {tab === "watch" && <VariantB state={picker} />}
        {tab === "runs" && <RunsView />}
      </main>
    </div>
  );
}
