// OpenAI collector: reads organization projects, users, and project API keys
// through the OpenAI Organization Admin API.
//
// Read-only. Needs an Admin API key (OPENAI_ADMIN_KEY). Never stores redacted_value.

import { getJson } from "../http.js";

const DEFAULT_BASE_URL = "https://api.openai.com";
const DAY_MS = 24 * 60 * 60 * 1000;

function headers(adminKey) {
  return { Authorization: `Bearer ${adminKey}` };
}

async function listAll(baseUrl, path, hdrs, opts) {
  const items = [];
  let after;
  do {
    const url = new URL(path, baseUrl);
    url.searchParams.set("limit", "100");
    if (after) url.searchParams.set("after", after);
    const page = await getJson(url, hdrs, opts);
    items.push(...(page.data ?? []));
    after = page.has_more ? page.last_id : undefined;
  } while (after);
  return items;
}

export async function collectOpenai({
  adminKey,
  baseUrl = DEFAULT_BASE_URL,
  unusedDays = 30,
  now = new Date(),
  fetchImpl,
} = {}) {
  if (!adminKey) throw new Error("OPENAI_ADMIN_KEY is not set");
  const hdrs = headers(adminKey);
  const opts = fetchImpl ? { fetchImpl } : {};

  const [projects, users] = await Promise.all([
    listAll(baseUrl, "/v1/organization/projects", hdrs, opts),
    listAll(baseUrl, "/v1/organization/users", hdrs, opts),
  ]);

  const userById = new Map(users.map((u) => [u.id, u]));
  const activeProjects = projects.filter((p) => p.status !== "archived");

  const keyGroups = await Promise.all(
    activeProjects.map(async (proj) => {
      const keys = await listAll(baseUrl, `/v1/organization/projects/${proj.id}/api_keys`, hdrs, opts);
      return keys.map((k) => ({ proj, k }));
    }),
  );

  const cutoffMs = now.getTime() - unusedDays * DAY_MS;

  const identities = keyGroups
    .flat()
    .map(({ proj, k }) => {
      const ownerType = k.owner?.type ?? null;
      const ownerObj = ownerType === "user" ? k.owner.user : ownerType === "service_account" ? k.owner.service_account : null;
      const ownerId = ownerObj?.id ?? null;
      const user = ownerType === "user" && ownerId ? userById.get(ownerId) : null;

      const createdBy = ownerId
        ? {
            type: ownerType,
            id: ownerId,
            ...(user ? { email: user.email, name: user.name, in_org: true } : { name: ownerObj?.name ?? null, in_org: ownerType === "user" ? false : undefined }),
          }
        : null;

      const createdAtIso = k.created_at ? new Date(k.created_at * 1000).toISOString() : null;
      const lastUsedIso = k.last_used_at ? new Date(k.last_used_at * 1000).toISOString() : null;
      const isUnused =
        createdAtIso &&
        new Date(createdAtIso).getTime() < cutoffMs &&
        (!lastUsedIso || new Date(lastUsedIso).getTime() < cutoffMs);

      const flags = [];
      if (isUnused) {
        flags.push({ type: "unused", detail: `no usage in ${unusedDays} days` });
      }
      if (ownerType === "service_account") {
        flags.push({ type: "service_account_key", detail: `owned by service account ${ownerObj?.name ?? ownerId}` });
      }

      return {
        id: `openai:api_key:${k.id}`,
        source: "openai",
        kind: "api_key",
        name: k.name || k.id,
        status: proj.status === "archived" ? "inactive" : "active",
        created_at: createdAtIso,
        expires_at: null,
        created_by: createdBy,
        scope: { type: "project", project_id: proj.id, project_name: proj.name },
        grants: [`project:${proj.name}`],
        flags,
        details: {
          owner_type: ownerType,
          last_used_at: lastUsedIso,
        },
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  return {
    source: "openai",
    context: {
      projects: activeProjects.length,
      notes: [],
    },
    identities,
  };
}
