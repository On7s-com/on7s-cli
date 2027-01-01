// Compares what people declared in agents.json with what was observed, and suggests
// which identities may belong to one agent.

import { severityFor } from "./diff.js";

// `couldObserve(id)` tells whether this scan was able to see an identity at all. If not,
// its absence says nothing about the declaration.
export function reconcileDeclared(agentsDoc, observedIdentities = [], { couldObserve = () => true, needsOwner = () => true } = {}) {
  if (!agentsDoc) return { findings: [], summary: null };

  const byId = new Map(observedIdentities.map((i) => [i.id, i]));
  const claimedIds = new Set();
  const findings = [];
  const push = (type, identity, name, detail, subject) =>
    findings.push({ type, severity: severityFor(type), identity, name, detail, ...(subject ? { subject } : {}) });

  for (const agent of agentsDoc.agents) {
    if (!agent.owner || !agent.purpose) {
      push(
        "incomplete_declaration",
        agent.id,
        agent.name ?? agent.id,
        `missing ${!agent.owner ? "owner" : "purpose"} in agents.json`,
      );
    }

    const linked = agent.identities ?? [];
    for (const id of linked) {
      claimedIds.add(id);
      const obs = byId.get(id);
      if (!obs) {
        if (!couldObserve(id)) continue;
        push(
          "stale_declaration",
          id,
          agent.name ?? agent.id,
          `declared identity ${id} was not observed in current scan`,
        );
        continue;
      }
      if (obs.status !== "active") continue;

      if (Array.isArray(agent.intended_grants)) {
        const allowed = new Set(agent.intended_grants);
        for (const g of obs.grants ?? []) {
          if (!allowed.has(g)) {
            push(
              "scope_exceeded",
              obs.id,
              agent.name ?? agent.id,
              `observed grant "${g}" on ${obs.name} exceeds intended_grants`,
              g,
            );
          }
        }
      }
    }
  }

  for (const obs of observedIdentities) {
    if (obs.status !== "active") continue;
    if (!claimedIds.has(obs.id) && needsOwner(obs.id)) {
      push(
        "undeclared_identity",
        obs.id,
        obs.name,
        "active identity is not claimed by any agent in agents.json",
      );
    }
  }

  return {
    findings,
    summary: {
      declaredAgents: agentsDoc.agents.length,
      claimedIdentities: claimedIds.size,
      unclaimedActive: findings.filter((f) => f.type === "undeclared_identity").length,
    },
  };
}

const normalizeAgentKey = (name = "") =>
  name
    .toLowerCase()
    .replace(/\.(ya?ml|json)$/i, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

// Tokens that describe the container, not the agent. Removing them lets
// "pr-reviewer", "PR Reviewer" and "pr-reviewer.yml" compare as the same name.
const GENERIC_TOKENS = new Set([
  "bot", "agent", "api", "key", "keys", "token", "pat", "app", "installation",
  "workflow", "config", "repo", "repository", "github", "slack", "anthropic",
  "openai", "service", "account", "user", "yml", "yaml", "json",
]);

// Slack's created_at comes from `updated`, so it is not a creation time.
const TIME_RELIABLE = new Set(["anthropic", "openai", "github"]);
const TIME_WINDOW_MS = 10 * 60 * 1000;

function nameTokens(name = "") {
  return new Set(
    String(name)
      .replace(/\.(ya?ml|json)$/i, "")
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t && !GENERIC_TOKENS.has(t)),
  );
}

function jaccard(a, b) {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

function sharedTokens(a, b) {
  return [...a].filter((t) => b.has(t)).sort();
}

// A workflow's grants include `secret:NAME` for every secret it reads.
// If the secret is named after the agent (PR_REVIEWER_KEY), it links the
// workflow to the key that secret holds.
function secretTokens(identity) {
  const out = new Set();
  for (const g of identity.grants ?? []) {
    if (typeof g === "string" && g.startsWith("secret:")) {
      for (const t of nameTokens(g.slice("secret:".length))) out.add(t);
    }
  }
  return out;
}

function creatorKey(identity) {
  const c = identity.created_by;
  if (!c) return null;
  return (c.email || c.id || "").toLowerCase() || null;
}

function createdMs(identity) {
  if (!TIME_RELIABLE.has(identity.source)) return null;
  const t = Date.parse(identity.created_at ?? "");
  return Number.isFinite(t) ? t : null;
}

// Score a possible link between two identities from different sources.
// Returns null when the evidence is too weak to suggest a link.
function linkScore(a, b) {
  if (a.source === b.source) return null;

  const nameScore = jaccard(a.tokens, b.tokens);
  const creatorMatch = Boolean(a.creator && a.creator === b.creator);
  const timeClose = Boolean(
    a.createdMs && b.createdMs && Math.abs(a.createdMs - b.createdMs) <= TIME_WINDOW_MS,
  );
  const secretMatch =
    jaccard(a.secretTokens, b.tokens) >= 0.5 || jaccard(b.secretTokens, a.tokens) >= 0.5;

  const reasons = [];
  if (secretMatch) reasons.push("a workflow references a secret named after this agent");
  const shared = sharedTokens(a.tokens, b.tokens);
  if (shared.length) reasons.push(`names share ${shared.join(", ")}`);
  if (creatorMatch) reasons.push(`same creator ${a.creator}`);
  if (timeClose) reasons.push("created within 10 minutes");

  let confidence = null;
  if (secretMatch || nameScore >= 0.8 || (creatorMatch && nameScore >= 0.5)) confidence = "high";
  else if (nameScore >= 0.5 || (creatorMatch && timeClose) || (creatorMatch && nameScore >= 0.34))
    confidence = "medium";
  if (!confidence) return null;

  return { confidence, reasons };
}

function canonicalId(items) {
  const counts = new Map();
  for (const i of items) {
    const k = normalizeAgentKey(i.name) || normalizeAgentKey(i.id);
    if (k) counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? "agent";
}

function pickOwner(items) {
  const counts = new Map();
  for (const i of items) {
    const c = i.created_by?.email || i.created_by?.id || i.details?.suggested_owners?.[0];
    if (c) counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? "<owner@org>";
}

export function suggestClaims(observedIdentities = [], agentsDoc = null) {
  const claimed = new Set();
  for (const agent of agentsDoc?.agents ?? []) {
    for (const id of agent.identities ?? []) claimed.add(id);
  }

  const nodes = observedIdentities
    .filter((i) => i.status === "active" && !claimed.has(i.id))
    .map((i) => ({
      ...i,
      tokens: nameTokens(i.name),
      secretTokens: secretTokens(i),
      creator: creatorKey(i),
      createdMs: createdMs(i),
    }));

  // Union-find over cross-source links, so a chain of evidence becomes one agent.
  const parent = new Map(nodes.map((n) => [n.id, n.id]));
  const find = (x) => {
    while (parent.get(x) !== x) {
      parent.set(x, parent.get(parent.get(x)));
      x = parent.get(x);
    }
    return x;
  };
  const union = (a, b) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };

  const edges = [];
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const link = linkScore(nodes[i], nodes[j]);
      if (!link) continue;
      union(nodes[i].id, nodes[j].id);
      edges.push({ a: nodes[i].id, b: nodes[j].id, ...link });
    }
  }

  const groups = new Map();
  for (const n of nodes) {
    const root = find(n.id);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(n);
  }

  const suggestions = [];
  for (const items of groups.values()) {
    const ids = items.map((i) => i.id).sort();
    const sources = [...new Set(items.map((i) => i.source))].sort();
    const groupEdges = edges.filter((e) => ids.includes(e.a) && ids.includes(e.b));
    const confidence = groupEdges.some((e) => e.confidence === "high")
      ? "high"
      : groupEdges.length
        ? "medium"
        : "low";
    const reasons = [...new Set(groupEdges.flatMap((e) => e.reasons))];
    // Its own source already says who owns it and what it is for.
    if (!reasons.length && items[0].details?.owner && items[0].details.purpose) continue;
    if (!reasons.length) reasons.push("unclaimed active identity");
    const id = canonicalId(items);
    const owner = pickOwner(items);
    suggestions.push({ id, sources, identities: ids, owner, confidence, reasons });
  }

  const rank = { high: 0, medium: 1, low: 2 };
  return suggestions.sort(
    (a, b) =>
      rank[a.confidence] - rank[b.confidence] ||
      b.sources.length - a.sources.length ||
      a.id.localeCompare(b.id),
  );
}
