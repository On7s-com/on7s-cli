// GitHub collector. Read-only. Finds five kinds of identity:
//   app_installation   GitHub Apps installed on the org, with their permissions
//   fine_grained_pat   fine-grained tokens with access to org resources (GitHub App auth only; skipped otherwise)
//   workflow_agent     workflows that run an AI agent, with their token permissions, secrets and triggers
//   workflow_model_use workflows that call a model without giving it a choice of actions
//   repo_agent_config  a repo's agent config: MCP servers, Claude permission rules, instruction files
//
// Token: a classic token with `repo` and `admin:read` (org owner), or a fine-grained token / GitHub App
// with read access to contents, actions, metadata and org administration. Missing access is reported, not fatal.

import { getJson, getAllLinked, HttpError } from "../http.js";
import { localActions, scanWorkflow, workflowAgents, workflowGrants, workflowFlags } from "./workflow.js";
import {
  isConfigFile, isMcpFile, scanMcpConfig, scanClaudeSettings,
  isManifestFile, isCodeownersFile, scanManifest, parseCodeowners, topCommitters,
} from "./github-scan.js";

const DEFAULT_BASE_URL = "https://api.github.com";
const DAY_MS = 864e5;
const MAX_SKIPPED_NAMED = 10;
const HISTORY_DAYS = 30;
const MAX_MANIFESTS = 40; // dependency files read per repository

const decodeBlob = (b) => Buffer.from(b.content ?? "", b.encoding === "base64" ? "base64" : "utf8").toString("utf8");

export async function collectGithub({ token, owner, baseUrl = DEFAULT_BASE_URL, now = new Date(), readRuns = false, fetchImpl } = {}) {
  if (!token) throw new Error("GITHUB_TOKEN is not set");
  if (!owner) throw new Error("ON7S_GITHUB_OWNER is not set (an org or user name)");
  const hdrs = {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "on7s",
  };
  const opts = fetchImpl ? { fetchImpl } : {};
  const api = (path) => new URL(path, baseUrl);
  const get = (path) => getJson(api(path), hdrs, opts);
  const getAll = (path, pick) => {
    const url = api(path);
    url.searchParams.set("per_page", "100");
    return getAllLinked(url, hdrs, opts, pick);
  };

  const notes = []; // what we could not see, and why
  const unseen = []; // id prefixes behind those notes, so the scan does not report them as removed
  const optional = async (what, fn, prefixes = []) => {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof HttpError && [401, 403, 404, 409].includes(err.status)) {
        notes.push(`${what}: not visible with this token (${err.status})`);
        // 409 means the repository is empty, which is a real answer.
        if (err.status !== 409) unseen.push(...prefixes);
        return null;
      }
      throw err;
    }
  };

  // GitHub lists a user's private repositories only to that user, at a different address.
  const listPersonalRepos = async () => {
    const me = await get("/user").catch((err) => {
      if (err instanceof HttpError && [401, 403, 404].includes(err.status)) return null;
      throw err;
    });
    if (me?.login?.toLowerCase() !== owner.toLowerCase()) {
      notes.push(`only public repositories of ${owner} were checked: the token does not belong to that account`);
      return getAll(`/users/${encodeURIComponent(owner)}/repos?type=owner`);
    }
    const mine = await getAll("/user/repos?affiliation=owner&visibility=all");
    if (!mine.some((r) => r.private))
      notes.push(`no private repositories of ${owner} were listed: there are none, or the token may not have access to them`);
    return mine;
  };

  // How a workflow really ran lately. One extra request per agent workflow, so only when asked for.
  const runHistory = async (repo, file) => {
    const since = new Date(now - HISTORY_DAYS * DAY_MS).toISOString().slice(0, 10);
    const found = await optional(`run history of ${repo}/${file}`, () =>
      get(`/repos/${repo}/actions/workflows/${encodeURIComponent(file)}/runs?per_page=100&created=${encodeURIComponent(`>=${since}`)}`));
    if (!found) return {};
    const runs = found.workflow_runs ?? [];
    const count = (values) => {
      const n = new Map();
      for (const v of values) n.set(v, (n.get(v) ?? 0) + 1);
      return [...n].sort(([a], [b]) => a.localeCompare(b));
    };
    const [day, most] = count(runs.map((r) => r.created_at.slice(0, 10))).reduce((max, d) => (d[1] > max[1] ? d : max), [null, 0]);
    return {
      runs: {
        window_days: HISTORY_DAYS,
        count: found.total_count,
        read: runs.length,
        events: Object.fromEntries(count(runs.map((r) => r.event))),
        busiest_day: day ? { day, runs: most } : null,
        from_forks: runs.filter((r) => r.head_repository && r.head_repository.full_name !== repo).length,
      },
    };
  };

  const ownerInfo = await get(`/users/${encodeURIComponent(owner)}`);
  const isOrg = ownerInfo.type === "Organization";
  const identities = [];

  // 1. App installations (org owners only)
  if (isOrg) {
    const installs = await optional("app installations", () =>
      getAll(`/orgs/${owner}/installations`, (b) => b.installations), ["github:app_installation:"]);
    for (const inst of installs ?? []) {
      identities.push({
        id: `github:app_installation:${inst.id}`,
        source: "github",
        kind: "app_installation",
        name: inst.app_slug,
        status: inst.suspended_at ? "suspended" : "active",
        created_at: inst.created_at,
        grants: [
          `repos:${inst.repository_selection}`,
          ...Object.entries(inst.permissions ?? {}).map(([k, v]) => `app:${k}:${v}`),
        ].sort(),
        details: { events: [...(inst.events ?? [])].sort(), updated_at: inst.updated_at },
      });
    }

    // 2. Fine-grained tokens with org access (only a GitHub App can list these)
    const pats = await optional("fine-grained tokens", () => getAll(`/orgs/${owner}/personal-access-tokens`),
      ["github:fine_grained_pat:"]);
    for (const t of pats ?? []) {
      const perms = t.permissions ?? {};
      const grants = [`repos:${t.repository_selection}`];
      for (const [group, map] of Object.entries(perms))
        for (const [k, v] of Object.entries(map ?? {})) grants.push(`${group}:${k}:${v}`);
      const lastUsed = t.token_last_used_at ? new Date(t.token_last_used_at) : null;
      identities.push({
        id: `github:fine_grained_pat:${t.token_id ?? t.id}`,
        source: "github",
        kind: "fine_grained_pat",
        name: t.token_name ?? `token ${t.token_id}`,
        status: t.token_expired ? "expired" : "active",
        created_at: t.access_granted_at,
        expires_at: t.token_expires_at ?? null,
        created_by: { type: "user", id: t.owner?.login ?? null },
        grants: grants.sort(),
        activity: { last_used_day: t.token_last_used_at?.slice(0, 10) ?? null },
        flags:
          !t.token_expired && (!lastUsed || now - lastUsed > 90 * DAY_MS)
            ? [{ type: "unused", detail: lastUsed ? "not used in 90 days" : "never used" }]
            : [],
      });
    }
  }

  // 3 + 4. Repositories: one tree call each, then read only the files that matter.
  const listed = isOrg ? await getAll(`/orgs/${owner}/repos?type=all`) : await listPersonalRepos();
  const repos = listed
    .filter((r) => !r.archived && !r.fork)
    .sort((a, b) => a.full_name.localeCompare(b.full_name));

  // A repository left out on purpose must not look like one that was checked and is clean.
  const skipped = listed
    .filter((r) => r.archived || r.fork)
    .map((r) => `${r.full_name} (${r.archived ? "archived" : "fork"})`)
    .sort((a, b) => a.localeCompare(b));
  if (skipped.length) {
    const more = skipped.length - MAX_SKIPPED_NAMED;
    notes.push(`${skipped.length} ${skipped.length === 1 ? "repository" : "repositories"} skipped: ` +
      `${skipped.slice(0, MAX_SKIPPED_NAMED).join(", ")}${more > 0 ? `, and ${more} more; all are in the snapshot, under repos_skipped` : ""}`);
  }

  for (const repo of repos) {
    const repoPrefixes = [`github:workflow:${repo.full_name}/`, `github:repo_agent_config:${repo.full_name}`];
    const tree = await optional(`tree of ${repo.full_name}`, () =>
      get(`/repos/${repo.full_name}/git/trees/${encodeURIComponent(repo.default_branch)}?recursive=1`), repoPrefixes);
    if (!tree) continue;
    if (tree.truncated) {
      notes.push(`${repo.full_name}: file tree truncated, some files not scanned`);
      unseen.push(...repoPrefixes);
    }
    const blobs = tree.tree.filter((e) => e.type === "blob");
    const readBlob = async (e) => decodeBlob(await get(`/repos/${repo.full_name}/git/blobs/${e.sha}`));

    // Actions stored in the repository, each read once and only when something uses it.
    const actions = new Map();
    const readActions = async (source) => {
      for (const folder of localActions(source)) {
        if (actions.has(folder)) continue;
        const base = folder === "." ? "action" : `${folder}/action`;
        const file = blobs.find((e) => e.path === `${base}.yml`) ?? blobs.find((e) => e.path === `${base}.yaml`);
        if (!file) continue;
        actions.set(folder, await readBlob(file));
        await readActions(actions.get(folder));
      }
    };

    // Workflows that run agents
    for (const wf of blobs.filter((e) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(e.path))) {
      const source = await readBlob(wf);
      await readActions(source);
      const scanned = scanWorkflow(source, { repo: repo.full_name, actions });
      const file = wf.path.split("/").pop();
      if (scanned.error) {
        notes.push(`${repo.full_name}/${file}: ${scanned.error}, not scanned`);
        unseen.push(`github:workflow:${repo.full_name}/${wf.path}`);
        continue;
      }
      for (const what of scanned.unread) notes.push(`${repo.full_name}/${file}: ${what}`);
      if (scanned.unread.length) unseen.push(`github:workflow:${repo.full_name}/${wf.path}`);
      if (!scanned.usesModel) continue;
      const agents = workflowAgents(scanned, { repo: repo.full_name, isPrivate: repo.private });
      const runs = await optional(`runs of ${repo.full_name}/${file}`, () =>
        get(`/repos/${repo.full_name}/actions/workflows/${encodeURIComponent(file)}/runs?per_page=1`));
      const last = runs?.workflow_runs?.[0];
      identities.push({
        id: `github:workflow:${repo.full_name}/${wf.path}`,
        source: "github",
        kind: scanned.isAgent ? "workflow_agent" : "workflow_model_use",
        name: `${repo.full_name}: ${file}`,
        status: "active",
        grants: workflowGrants(scanned),
        details: { repo: repo.full_name, private: repo.private, signals: scanned.signals, triggers: scanned.triggers, agents },
        activity: {
          runs_total: runs?.total_count ?? null,
          last_run_day: last?.created_at?.slice(0, 10) ?? null,
          last_run_event: last?.event ?? null,
          last_run_by: last?.triggering_actor?.login ?? last?.actor?.login ?? null,
          ...(readRuns && scanned.isAgent ? await runHistory(repo.full_name, file) : {}),
        },
        flags: workflowFlags(agents),
      });
    }

    // AI SDKs that the repository's own code depends on
    const manifests = blobs.filter((e) => isManifestFile(e.path)).sort((a, b) => a.path.length - b.path.length || a.path.localeCompare(b.path));
    if (manifests.length) {
      const sdks = new Map();
      const used = [];
      for (const f of manifests.slice(0, MAX_MANIFESTS)) {
        const m = scanManifest(f.path, await readBlob(f));
        if (m.error) { notes.push(`${repo.full_name}/${f.path}: ${m.error}, not scanned`); continue; }
        if (m.sdks.length) used.push(f.path);
        for (const s of m.sdks) sdks.set(s.sdk, s.class === "agent" || sdks.get(s.sdk) === "agent" ? "agent" : "model");
      }
      if (manifests.length > MAX_MANIFESTS) {
        notes.push(`${repo.full_name}: ${manifests.length - MAX_MANIFESTS} more dependency files not read`);
        unseen.push(`github:repo_ai:${repo.full_name}`);
      }
      if (sdks.size) {
        const owners = blobs.find((e) => isCodeownersFile(e.path));
        const hasAgent = [...sdks.values()].includes("agent");
        let suggested = owners ? parseCodeowners(await readBlob(owners)) : [];
        let ownerSource = suggested.length ? "codeowners" : null;
        if (!suggested.length) {
          const commits = await optional(`recent commits of ${repo.full_name}`, () => get(`/repos/${repo.full_name}/commits?per_page=30`));
          suggested = topCommitters(commits);
          if (suggested.length) ownerSource = "recent commits";
        }
        identities.push({
          id: `github:repo_ai:${repo.full_name}`,
          source: "github",
          kind: hasAgent ? "repo_agent" : "repo_model_use",
          name: `${repo.full_name}: in-code AI`,
          status: "active",
          grants: [],
          details: {
            repo: repo.full_name, private: repo.private,
            sdks: [...sdks.keys()].sort(), agent_sdks: [...sdks].filter(([, c]) => c === "agent").map(([k]) => k).sort(),
            manifests: used.sort(),
            suggested_owners: suggested,
            suggested_owners_from: ownerSource,
          },
          flags: [],
        });
      }
    }

    // Agent configuration checked into the repo
    const configs = blobs.filter((e) => isConfigFile(e.path));
    if (configs.length) {
      const grants = [];
      const flags = [];
      for (const f of configs.filter((e) => isMcpFile(e.path))) {
        const mcp = scanMcpConfig(await readBlob(f));
        if (mcp.error) flags.push({ type: "unreadable_config", detail: `${f.path}: ${mcp.error}`, subject: f.path });
        for (const s of mcp.servers) grants.push(`mcp:${s.name} (${s.transport}: ${s.target})`);
      }
      const settings = configs.find((e) => e.path === ".claude/settings.json");
      if (settings) {
        const cs = scanClaudeSettings(await readBlob(settings));
        for (const rule of cs.allow) grants.push(`allow:${rule}`);
        if (cs.defaultMode === "bypassPermissions")
          flags.push({ type: "permission_checks_off", detail: ".claude/settings.json sets defaultMode to bypassPermissions" });
      }
      identities.push({
        id: `github:repo_agent_config:${repo.full_name}`,
        source: "github",
        kind: "repo_agent_config",
        name: `${repo.full_name}: agent config`,
        status: "active",
        grants: [...new Set(grants)].sort(),
        details: { repo: repo.full_name, private: repo.private, files: configs.map((e) => e.path).sort() },
        flags,
      });
    }
  }

  identities.sort((a, b) => a.id.localeCompare(b.id));
  const listedByName = new Map(listed.map((r) => [r.full_name, r]));
  const removedWhy = (prev) => {
    const name = prev.details?.repo;
    if (!name) return null;
    const repo = listedByName.get(name);
    // GitHub answers the same way for a deleted repository and one the token cannot see.
    if (!repo) return `${name} is no longer visible: it was deleted or renamed, or the token lost access`;
    return repo.archived ? `${name} was archived` : null;
  };

  return {
    source: "github",
    coverage: { unseen },
    removedWhy, // for the local comparison only; never stored or uploaded
    identities,
    context: { owner, owner_type: ownerInfo.type, repos_scanned: repos.length, repos_skipped: skipped, notes },
  };
}
