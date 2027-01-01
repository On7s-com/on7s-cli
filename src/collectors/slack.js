// Slack collector: reads workspace bot users (and optional Enterprise Grid
// approved-app scopes) to inventory Slack bots and AI assistants.
//
// Read-only. Uses SLACK_TOKEN (needs users:read; optional admin.apps:read).

import { getJson } from "../http.js";

const DEFAULT_BASE_URL = "https://slack.com/api";

const HIGH_PRIVILEGE_SCOPES = new Set([
  "admin",
  "channels:history",
  "groups:history",
  "im:history",
  "mpim:history",
  "files:read",
  "users:read.email",
]);

function headers(token) {
  return { Authorization: `Bearer ${token}` };
}

async function slackGet(baseUrl, method, params, hdrs, opts) {
  const url = new URL(method, baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  }
  const body = await getJson(url, hdrs, opts);
  if (!body.ok) {
    const err = new Error(`Slack ${method} failed: ${body.error ?? "unknown_error"}`);
    err.slackError = body.error;
    throw err;
  }
  return body;
}

async function listUsers(baseUrl, hdrs, opts) {
  const members = [];
  let cursor;
  do {
    const res = await slackGet(baseUrl, "users.list", { limit: 200, cursor }, hdrs, opts);
    members.push(...(res.members ?? []));
    cursor = res.response_metadata?.next_cursor || undefined;
  } while (cursor);
  return members;
}

async function listApprovedApps(baseUrl, hdrs, opts, notes) {
  const byAppId = new Map();
  let cursor;
  try {
    do {
      const res = await slackGet(baseUrl, "admin.apps.approved.list", { limit: 100, cursor }, hdrs, opts);
      for (const entry of res.approved_apps ?? []) {
        const appId = entry.app?.id;
        if (!appId) continue;
        const scopes = (entry.scopes ?? []).map((s) => s.name ?? s).filter(Boolean).sort();
        byAppId.set(appId, {
          name: entry.app?.name ?? null,
          scopes,
          is_internal: Boolean(entry.app?.is_internal),
        });
      }
      cursor = res.response_metadata?.next_cursor || undefined;
    } while (cursor);
  } catch (err) {
    if (["missing_scope", "not_allowed_token_type", "feature_not_enabled", "unknown_method"].includes(err.slackError)) {
      notes.push("admin.apps.approved.list unavailable for this token; Slack app OAuth scopes not collected");
      return null;
    }
    throw err;
  }
  return byAppId;
}

export async function collectSlack({
  token,
  baseUrl = DEFAULT_BASE_URL,
  now = new Date(),
  fetchImpl,
} = {}) {
  if (!token) throw new Error("SLACK_TOKEN is not set");
  const hdrs = headers(token);
  const opts = fetchImpl ? { fetchImpl } : {};
  const notes = [];

  const [teamRes, members, approvedApps] = await Promise.all([
    slackGet(baseUrl, "team.info", {}, hdrs, opts).catch(() => null),
    listUsers(baseUrl, hdrs, opts),
    listApprovedApps(baseUrl, hdrs, opts, notes),
  ]);

  const team = teamRes?.team ?? null;
  const bots = members.filter((m) => m.is_bot && m.id !== "USLACKBOT");

  const identities = bots
    .map((b) => {
      const appId = b.profile?.api_app_id ?? null;
      const appInfo = appId ? approvedApps?.get(appId) : null;
      const grants = appInfo?.scopes ?? (b.is_admin ? ["workspace:admin"] : ["bot:installed"]);

      const flags = [];
      if (b.is_admin || b.is_owner) {
        flags.push({ type: "slack_bot_admin", detail: "bot user has workspace admin or owner role" });
      }
      const riskyScopes = (appInfo?.scopes ?? []).filter((s) => HIGH_PRIVILEGE_SCOPES.has(s));
      if (riskyScopes.length) {
        flags.push({
          type: "slack_broad_scopes",
          detail: `app holds high-privilege scopes: ${riskyScopes.join(", ")}`,
        });
      }

      return {
        id: `slack:bot:${b.id}`,
        source: "slack",
        kind: "bot",
        name: b.profile?.real_name || b.real_name || b.name || b.id,
        status: b.deleted ? "inactive" : "active",
        created_at: b.updated ? new Date(b.updated * 1000).toISOString() : null,
        expires_at: null,
        created_by: null,
        scope: team ? { type: "workspace", workspace_id: team.id, workspace_name: team.name } : { type: "workspace" },
        grants: [...grants].sort(),
        flags,
        details: {
          bot_id: b.profile?.bot_id ?? null,
          api_app_id: appId,
          handle: b.name ?? null,
          ...(appInfo ? { is_internal: appInfo.is_internal } : {}),
        },
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  return {
    source: "slack",
    coverage: { unseen: [], app_scopes: approvedApps ? "known" : "unknown" },
    context: {
      team: team ? { id: team.id, name: team.name } : null,
      notes,
    },
    identities,
  };
}
