import type {
  AlertGroup,
  AlertRow,
  ChannelInfo,
  FamilyPage,
  RunRow,
  Techno,
} from "./types";

const TOKEN_KEY = "gardiave-admin-token";

export const getToken = () => sessionStorage.getItem(TOKEN_KEY) ?? "";
export const setToken = (value: string) => {
  if (value) sessionStorage.setItem(TOKEN_KEY, value);
  else sessionStorage.removeItem(TOKEN_KEY);
};

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      /* corps non JSON : on garde le statut */
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const searchTechnos = (q: string, limit = 100, offset = 0) =>
  request<{ total: number; items: Techno[] }>(
    `/technos?q=${encodeURIComponent(q)}&limit=${limit}&offset=${offset}`
  );

export const getInventory = () => request<{ technos: string[] }>("/inventory");

export const saveInventory = (technos: string[]) =>
  request<{ saved: number; rejected: string[]; technos: string[] }>("/inventory", {
    method: "PUT",
    headers: { "X-Admin-Token": getToken() },
    body: JSON.stringify({ technos }),
  });

export const getAlertGroups = () =>
  request<{ groups: AlertGroup[]; items: AlertRow[] }>("/alerts?grouped=1&limit=200");

export const getRuns = () => request<{ items: RunRow[] }>("/runs?limit=30");

export const getChannels = () => request<ChannelInfo>("/notify/channels");

export const testNotification = () =>
  request<{ receipts: { channel: string; ok: boolean; detail: string }[] }>("/notify/test", {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
  });

// --- familles de produits (grain de coche) --------------------------------

export const getFamilies = (q = "") =>
  request<FamilyPage>(`/families?q=${encodeURIComponent(q)}`);

export const toggleFamily = (key: string, watch: boolean) =>
  request<{ ok: boolean; family: string; watched: boolean; vendors: string[]; saved: number }>(
    `/families/${encodeURIComponent(key)}`,
    {
      method: "POST",
      headers: { "X-Admin-Token": getToken() },
      body: JSON.stringify({ watch }),
    }
  );

// --- vague 2 : canaux, cycle, suivi, import, avis, export -----------------

export interface ChannelInfo2 {
  key: string;
  label: string;
  kind: string;
  hint: string;
  linked: boolean;
  source: string | null;
}

export const getChannels2 = () => request<{ channels: ChannelInfo2[] }>("/channels");

export const setChannel = (key: string, webhook: string) =>
  request<{ ok: boolean }>(`/channels/${key}`, {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
    body: JSON.stringify({ webhook }),
  });

export const clearChannel = (key: string) =>
  request<{ ok: boolean }>(`/channels/${key}`, {
    method: "DELETE",
    headers: { "X-Admin-Token": getToken() },
  });

export const testChannel = (key: string) =>
  request<{ key: string; receipts: { channel: string; ok: boolean; detail: string }[] }>(
    `/channels/${key}/test`,
    { method: "POST", headers: { "X-Admin-Token": getToken() } }
  );

export interface CycleStatus {
  schedule: string;
  schedules: { key: string; label: string; minutes: number }[];
  running: boolean;
  last_run: { started_at: string; stats: Record<string, unknown> } | null;
}

export const getCycle = () => request<CycleStatus>("/cycle");

export const setSchedule = (schedule: string) =>
  request<{ ok: boolean; rescheduled: boolean }>("/cycle/schedule", {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
    body: JSON.stringify({ schedule }),
  });

export const runCycleNow = () =>
  request<{ started: boolean; background: boolean }>("/cycle/run", {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
  });

export interface TrackingInfo {
  counts: Record<string, number>;
  statuses: { key: string; label: string; description: string }[];
  backlog: {
    cve_id: string;
    priority: string;
    technos: string;
    cvss: number | null;
    published: string | null;
    status: string;
  }[];
}

export const getTracking = () => request<TrackingInfo>("/tracking");

export const setAlertStatus = (cveId: string, status: string) =>
  request<{ cve_id: string; status: string }>(`/alerts/${cveId}/status`, {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
    body: JSON.stringify({ status, by: "ui" }),
  });

export const detectInventory = (filename: string, content: string) =>
  request<{ file: string; ecosystem: string; packages: string[]; families: string[]; count: number; error?: string }>(
    "/inventory/detect",
    {
      method: "POST",
      headers: { "X-Admin-Token": getToken() },
      body: JSON.stringify({ filename, content }),
    }
  );

export const importInventory = (filename: string, content: string) =>
  request<{ imported: number; families: string[]; inventory_size: number }>(
    "/inventory/import",
    {
      method: "POST",
      headers: { "X-Admin-Token": getToken() },
      body: JSON.stringify({ filename, content }),
    }
  );

export interface Advisory {
  id: string;
  source: string;
  title: string;
  url: string;
  published: string | null;
  summary: string | null;
}

export const getAdvisories = () =>
  request<{ items: Advisory[] }>("/advisories?limit=50");

export const refreshAdvisories = () =>
  request<{ totals: Record<string, number> }>("/advisories/refresh", {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
  });
