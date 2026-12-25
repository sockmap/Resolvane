export interface Upstream {
  address: string;
  encrypted: boolean;
  healthy: boolean;
  answered: number;
  failed: number;
  latency_ms: number;
  last_error: string;
}

export interface List {
  name: string;
  allow: boolean;
  domains: number;
  skipped: number;
}

export interface Rules {
  allow: string[];
  block: string[];
}

export interface Status {
  version: string;
  listen: string[];
  paused_for: number;
  stats: { total: number; outcomes: Record<string, number> };
  upstreams: Upstream[];
  cache: { entries: number };
  filter: { rules: number; lists: List[] };
  rules: Rules;
  rules_saved: boolean;
}

export interface Entry {
  time: string;
  domain: string;
  type: string;
  outcome: string;
}

export interface History {
  enabled: boolean;
  entries: Entry[];
}

export interface Decision {
  blocked: boolean;
  allowed: boolean;
  rule: string;
  list: string;
}

export type RuleAction = "allow" | "block" | "remove";

export async function call<T>(path: string, body?: object): Promise<T> {
  const headers: Record<string, string> = { "X-Resolvane": "1" };
  if (body) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(`/api/${path}`, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error("Resolvane is not answering. Is it still running?");
  }
  const result = (await response.json()) as T & { error?: string };
  if (!response.ok) throw new Error(result.error ?? "The request failed.");
  return result;
}
