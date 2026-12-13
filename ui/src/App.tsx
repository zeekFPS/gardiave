import { useState } from "react";
import { AlertsView } from "./AlertsView";
import { RunsView } from "./RunsView";
import VariantA from "./VariantA";
import VariantB from "./VariantB";
import { useFamilyPicker } from "./useFamilyPicker";

type Tab = "alerts" | "watch" | "runs";
type Variant = "A" | "B";

const TABS: { id: Tab; label: string }[] = [
  { id: "alerts", label: "alertes" },
  { id: "watch", label: "périmètre" },
  { id: "runs", label: "historique" },
];

function readVariant(): Variant {
  const stored = localStorage.getItem("gardiave-variant");
  return stored === "B" ? "B" : "A";
}

export default function App() {
  const [tab, setTab] = useState<Tab>("watch");
  const [variant, setVariant] = useState<Variant>(readVariant);
  const picker = useFamilyPicker();

  const choose = (next: Variant) => {
    localStorage.setItem("gardiave-variant", next);
    setVariant(next);
  };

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
          <span>variante</span>
          <button className={variant === "A" ? "on" : ""} onClick={() => choose("A")}>A</button>
          <button className={variant === "B" ? "on" : ""} onClick={() => choose("B")}>B</button>
        </div>
      </header>
      <main>
        {tab === "alerts" && <AlertsView />}
        {tab === "watch" && variant === "A" && <VariantA state={picker} />}
        {tab === "watch" && variant === "B" && <VariantB state={picker} />}
        {tab === "runs" && <RunsView />}
      </main>
    </div>
  );
}
