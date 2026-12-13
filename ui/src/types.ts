export interface Techno {
  id: number;
  vendor: string;
  product: string;
  sources: string;
}

export interface TechnoPage {
  total: number;
  items: Techno[];
}

export interface CveBrief {
  id: string;
  title: string | null;
  cvss: number | null;
  epss: number | null;
  reasons: string[];
  fixed_versions: string[];
}

export interface AlertGroup {
  techno: string;
  priority: "P0" | "P1" | "P2";
  date: string;
  count: number;
  max_cvss: number | null;
  headline: string;
  cves: CveBrief[];
}

export interface AlertRow {
  id: number;
  cve_id: string;
  priority: string;
  reasons: string[];
  technos: string[];
  created_at: string;
  title: string | null;
  cvss: number | null;
  epss: number | null;
  published: string | null;
}

export interface RunRow {
  id: number;
  started_at: string | null;
  finished_at: string | null;
  stats: Record<string, unknown>;
}

export interface ChannelInfo {
  configured: string;
  channels: { name: string; available: boolean }[];
}

export interface Family {
  key: string;
  label: string;
  category: string;
  count: number;
  vendors: string[];
  watched: boolean;
}

export interface FamilyPage {
  total: number;
  families: Family[];
  categories: { key: string; label: string; description: string; count: number }[];
}
