import type { AlertGroup, AlertRow, ChannelInfo, RunRow, TechnoPage } from "./types";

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
  request<TechnoPage>(`/technos?q=${encodeURIComponent(q)}&limit=${limit}&offset=${offset}`);

export const getInventory = () => request<{ technos: string[] }>("/inventory");

export const saveInventory = (technos: string[]) =>
  request<{ saved: number; rejected: string[]; technos: string[] }>("/inventory", {
    method: "PUT",
    headers: { "X-Admin-Token": getToken() },
    body: JSON.stringify({ technos }),
  });

export const getAlertGroups = () =>
  request<{ groups: AlertGroup[]; items: AlertRow[] }>("/alerts?grouped=1&limit=200");

export const getAlerts = (priority = "") =>
  request<{ items: AlertRow[] }>(`/alerts?limit=200${priority ? `&priority=${priority}` : ""}`);

export const getRuns = () => request<{ items: RunRow[] }>("/runs?limit=30");

export const getChannels = () => request<ChannelInfo>("/notify/channels");

export const testNotification = () =>
  request<{ receipts: { channel: string; ok: boolean; detail: string }[] }>("/notify/test", {
    method: "POST",
    headers: { "X-Admin-Token": getToken() },
  });
