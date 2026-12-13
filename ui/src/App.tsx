import { useState } from "react";
import { AlertsView } from "./AlertsView";
import { InventoryView } from "./InventoryView";
import { RunsView } from "./RunsView";

type Tab = "alerts" | "inventory" | "runs";

const TABS: { id: Tab; label: string }[] = [
  { id: "alerts", label: "Alertes" },
  { id: "inventory", label: "Inventaire" },
  { id: "runs", label: "Historique" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("alerts");

  return (
    <div className="app">
      <header className="topbar">
        <h1>
          <span className="logo">◈</span> Gardiave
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
      </header>
      <main>
        {tab === "alerts" && <AlertsView />}
        {tab === "inventory" && <InventoryView />}
        {tab === "runs" && <RunsView />}
      </main>
      <footer>
        <span>Gardiave 0.2 · alertes rares et justes</span>
        <span className="muted">lecture publique, écriture protégée</span>
      </footer>
    </div>
  );
}
