// Anthropic collector: reads the organization's API keys, workspaces, users
// and recent usage through the Admin API, and turns each key into an identity.
//
// Read-only. Needs an Admin API key (sk-ant-admin...). Never stores secret values;
// the key hint is left out of snapshots on purpose.

import { getJson } from "../http.js";

const DEFAULT_BASE_URL = "https://api.anthropic.com";
const DAY_MS = 24 * 60 * 60 * 1000;

function headers(adminKey) {
  return { "x-api-key": adminKey, "anthropic-version": "2023-06-01" };
}

// Cursor pagination used by the list endpoints: has_more + last_id -> after_id.
async function listAll(baseUrl, path, params, hdrs, opts) {
  const items = [];
  let afterId;
  do {
    const url = new URL(path, baseUrl);
    for (const [k, v] of Object.entries({ limit: 1000, ...params })) url.searchParams.set(k, v);
    if (afterId) url.searchParams.set("after_id", afterId);
    const page = await getJson(url, hdrs, opts);
    items.push(...page.data);
    afterId = page.has_more ? page.last_id : undefined;
  } while (afterId);
  return items;
}

// Daily usage per key and model over the window. Page-token pagination: has_more + next_page -> page.
async function usageByKey(baseUrl, hdrs, startingAt, endingAt, opts) {
  const byKey = new Map();
  let page;
  do {
    const url = new URL("/v1/organizations/usage_report/messages", baseUrl);
    url.searchParams.set("starting_at", startingAt.toISOString());
    url.searchParams.set("ending_at", endingAt.toISOString());
    url.searchParams.set("bucket_width", "1d");
    url.searchParams.set("limit", "31");
    url.searchParams.append("group_by[]", "api_key_id");
    url.searchParams.append("group_by[]", "model");
    if (page) url.searchParams.set("page", page);
    const res = await getJson(url, hdrs, opts);

    for (const bucket of res.data) {
      for (const r of bucket.results) {
        if (!r.api_key_id) continue; // usage not tied to a key (e.g. console)
        const input =
          (r.uncached_input_tokens ?? 0) +
          (r.cache_read_input_tokens ?? 0) +
          (r.cache_creation?.ephemeral_5m_input_tokens ?? 0) +
          (r.cache_creation?.ephemeral_1h_input_tokens ?? 0);
        const output = r.output_tokens ?? 0;
        if (input + output === 0) continue;

        const u = byKey.get(r.api_key_id) ?? { input_tokens: 0, output_tokens: 0, models: new Set(), active_days: new Set() };
        u.input_tokens += input;
        u.output_tokens += output;
        if (r.model) u.models.add(r.model);
        u.active_days.add(bucket.starting_at.slice(0, 10));
        byKey.set(r.api_key_id, u);
      }
    }
    page = res.has_more ? res.next_page : undefined;
  } while (page);
  return byKey;
}

export async function collectAnthropic({
  adminKey,
  baseUrl = DEFAULT_BASE_URL,
  now = new Date(),
  usageDays = 30,
  fetchImpl,
} = {}) {
  if (!adminKey) throw new Error("ANTHROPIC_ADMIN_KEY is not set (needs an Admin API key, sk-ant-admin...)");
  const hdrs = headers(adminKey);
  const opts = fetchImpl ? { fetchImpl } : {};

  const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const windowStart = new Date(today.getTime() - usageDays * DAY_MS);

  const [keys, workspaces, users, usage] = await Promise.all([
    listAll(baseUrl, "/v1/organizations/api_keys", {}, hdrs, opts),
    listAll(baseUrl, "/v1/organizations/workspaces", { include_archived: "true" }, hdrs, opts),
    listAll(baseUrl, "/v1/organizations/users", {}, hdrs, opts),
    usageByKey(baseUrl, hdrs, windowStart, today, opts),
  ]);

  const wsById = new Map(workspaces.map((w) => [w.id, w]));
  const userById = new Map(users.map((u) => [u.id, u]));

  const identities = keys.map((k) => {
    const creator = k.created_by
      ? {
          type: k.created_by.type,
          id: k.created_by.id,
          ...(k.created_by.type === "user" && userById.has(k.created_by.id)
            ? { email: userById.get(k.created_by.id).email, name: userById.get(k.created_by.id).name, in_org: true }
            : { in_org: k.created_by.type === "user" ? false : undefined }),
        }
      : null;

    const scope =
      k.scope?.type === "workspace"
        ? { type: "workspace", workspace_id: k.scope.workspace_id, workspace_name: wsById.get(k.scope.workspace_id)?.name ?? null }
        : { type: k.scope?.type ?? "unknown" };

    const u = usage.get(k.id);
    const activity = {
      window_days: usageDays,
      input_tokens: u?.input_tokens ?? 0,
      output_tokens: u?.output_tokens ?? 0,
      active_days: u?.active_days.size ?? 0,
      last_active_day: u ? [...u.active_days].sort().at(-1) : null,
      models: u ? [...u.models].sort() : [],
    };

    return {
      id: `anthropic:api_key:${k.id}`,
      source: "anthropic",
      kind: "api_key",
      name: k.name,
      status: k.status,
      created_at: k.created_at,
      expires_at: k.expires_at ?? null,
      created_by: creator,
      scope,
      // What the key can reach. Anthropic keys have no finer permissions than their scope.
      grants: [scope.type === "workspace" ? `workspace:${scope.workspace_name ?? scope.workspace_id}` : `scope:${scope.type}`],
      activity,
    };
  });

  identities.sort((a, b) => a.id.localeCompare(b.id));

  return {
    source: "anthropic",
    identities,
    context: {
      workspaces: workspaces
        .map((w) => ({ id: w.id, name: w.name, archived: Boolean(w.archived_at) }))
        .sort((a, b) => a.id.localeCompare(b.id)),
      users: users
        .map((u) => ({ id: u.id, email: u.email, name: u.name, role: u.role }))
        .sort((a, b) => a.id.localeCompare(b.id)),
    },
  };
}
