// Compare two snapshots of one source and return change events.
// Events are facts about what changed; they are appended to an audit log and never edited.

const hasTokenUsage = (i) => typeof i.activity?.input_tokens === "number";
const usedTokens = (i) => (i.activity?.input_tokens ?? 0) + (i.activity?.output_tokens ?? 0);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function diffIdentities(prev = [], curr = [], at, { removedWhy } = {}) {
  const before = new Map(prev.map((i) => [i.id, i]));
  const after = new Map(curr.map((i) => [i.id, i]));
  const events = [];
  const ev = (type, i, detail = {}) =>
    events.push({ at, type, identity: i.id, source: i.source, name: i.name, ...detail });

  for (const [id, c] of after) {
    const p = before.get(id);
    if (!p) {
      ev("identity_added", c, { status: c.status, grants: c.grants, created_by: c.created_by?.email ?? c.created_by?.id ?? null });
      continue;
    }
    if (p.name !== c.name) ev("renamed", c, { from: p.name, to: c.name });
    if (p.status !== c.status) ev("status_changed", c, { from: p.status, to: c.status });
    if (!same(p.grants, c.grants)) {
      const added = c.grants.filter((g) => !p.grants.includes(g));
      const removed = p.grants.filter((g) => !c.grants.includes(g));
      ev("grants_changed", c, { added, removed });
    }
    if (c.status === "active" && p.created_by?.in_org === true && c.created_by?.in_org === false)
      ev("creator_left", c, { created_by: p.created_by.email ?? p.created_by.id });
    if (c.status === "active" && usedTokens(p) > 0 && usedTokens(c) === 0)
      ev("became_unused", c, { window_days: c.activity.window_days });
    if (usedTokens(p) === 0 && usedTokens(c) > 0)
      ev("became_active", c, { models: c.activity.models });
    const flagKey = (f) => `${f.type}::${f.subject ?? ""}`;
    const prevFlags = new Set((p.flags ?? []).map(flagKey));
    for (const f of c.flags ?? []) if (!prevFlags.has(flagKey(f))) ev("flag_raised", c, { flag: f.type, detail: f.detail });
    for (const key of ["triggers", "files", "unknown"]) {
      const a = p.details?.[key] ?? [];
      const b = c.details?.[key] ?? [];
      if (!same(a, b))
        ev(`${key}_changed`, c, { added: b.filter((x) => !a.includes(x)), removed: a.filter((x) => !b.includes(x)) });
    }
  }
  for (const [id, p] of before) {
    if (after.has(id)) continue;
    const reason = removedWhy?.(p);
    ev("identity_removed", p, { last_status: p.status, ...(reason ? { reason } : {}) });
  }
  return events;
}

export const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

// Only these sources report a creator. Slack bots have none, and GitHub app
// installations, workflows and repo configs do not expose one, so flagging
// them as "no known creator" would be noise.
const CREATOR_EXPECTED = new Set(["anthropic", "openai"]);

const FINDING_SEVERITY = {
  untrusted_input_with_write: "critical",
  permission_checks_off: "critical",
  powerful_agent_open_to_anyone: "critical",
  outside_text_with_write: "high",
  private_data_open_to_outsiders: "high",
  tools_open_to_anyone: "high",
  powerful_agent_reads_outside_text: "high",
  scope_exceeded: "high",
  org_wide_scope: "high",
  creator_not_in_org: "high",
  slack_bot_admin: "high",
  slack_broad_scopes: "high",
  token_permissions_not_declared: "high",
  unexpected_start: "high",
  undeclared_identity: "medium",
  no_known_creator: "medium",
  service_account_key: "medium",
  unreadable_config: "medium",
  unexpected_model: "medium",
  unexpected_volume: "medium",
  unused: "low",
  incomplete_declaration: "low",
  stale_declaration: "low",
};

export const FINDING_TYPES = Object.keys(FINDING_SEVERITY);
export const isKnownFindingType = (type) => Object.hasOwn(FINDING_SEVERITY, type);
export const severityFor = (type) => FINDING_SEVERITY[type] ?? "medium";

// What makes a finding the same one in the next scan. `subject` tells apart findings of one
// type on one identity, such as two excess grants. The detail text is left out: it can change.
export const findingKey = (f) => [f.type, f.identity, f.subject ?? ""].join("::");

// Standing findings: true right now, whether or not anything changed.
export function findings(identities, now) {
  const out = [];
  const push = (type, i, detail, subject) =>
    out.push({ type, severity: severityFor(type), identity: i.id, name: i.name, detail, ...(subject ? { subject } : {}) });

  for (const i of identities) {
    if (i.status !== "active") continue;
    const windowStart = new Date(now.getTime() - (i.activity?.window_days ?? 30) * 864e5);
    if (hasTokenUsage(i) && usedTokens(i) === 0 && new Date(i.created_at) < windowStart)
      push("unused", i, `no usage in ${i.activity.window_days} days`);
    if (CREATOR_EXPECTED.has(i.source) && !i.created_by) push("no_known_creator", i, "created_by is empty");
    else if (i.created_by?.in_org === false)
      push("creator_not_in_org", i, `creator ${i.created_by.id} is no longer a member`);
    if (i.scope?.type === "organization")
      push("org_wide_scope", i, "key is scoped to the whole organization");
    for (const f of i.flags ?? []) push(f.type, i, f.detail, f.subject);
  }
  return out;
}
