// Turns the facts someone gave about an agent into the shape every collector returns.
// The facts say what is true; the risk and the findings are worked out here. What is left
// out is unknown, and is named so that a person can fill it in.

import { STARTED_BY } from "./levels.js";
import { isOpen, maybeOpen, rateAgent } from "./risk.js";

export const START_WORDS = {
  anyone: STARTED_BY.anyone,
  company: STARTED_BY.company,
  chosen_people: STARTED_BY.chosen,
  schedule: STARTED_BY.schedule,
  unknown: STARTED_BY.unknown,
};
export const REACH_WORDS = ["read", "change", "unknown"];

// Can it do harm? true, false, or null when the facts do not say.
function power({ reach, credentials }) {
  if (reach?.some((r) => r.can === "change" || r.secret)) return true;
  if (!reach || !credentials || reach.some((r) => r.can === "unknown")) return null;
  // It holds credentials that are said to reach nothing, so something was left out.
  return credentials.length && !reach.length ? null : false;
}

// Can it read data that outsiders must not see? true, false, or null when the facts do not say.
function privacy({ reach }) {
  if (reach?.some((r) => r.private)) return true;
  return reach?.every((r) => r.private === false) ? false : null;
}

const openness = (f) => ({ startedBy: START_WORDS[f.started_by] ?? STARTED_BY.unknown, outsideText: f.outside_text ?? null });

// Many permissions of one service are shown as one, with the first few by name. The grants keep them all.
function shown(reach = []) {
  const groups = new Map();
  for (const r of reach) {
    const key = r.group ? `${r.group}|${r.can}|${r.private}|${r.secret}` : Symbol();
    if (!groups.has(key)) groups.set(key, { ...r, names: [] });
    groups.get(key).names.push(r.what);
  }
  return [...groups.values()].map(({ names, ...r }) => {
    if (!r.group) return r;
    const few = [...names].sort().slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");
    return { ...r, what: `${r.secret ? "secrets in " : ""}${r.group} (${few})` };
  });
}
const verb = (r) => (r.secret && r.can === "read" ? "use" : r.can === "unknown" ? "reach" : r.can);

/** What is not known, in words for a report. */
export function missingFacts(f) {
  return [
    ...(!f.started_by || f.started_by === "unknown" ? ["who can start it"] : []),
    ...(typeof f.outside_text !== "boolean" ? ["whether outsiders' text can reach it"] : []),
    ...(!f.credentials ? ["which credentials it uses"] : []),
    ...(!f.reach || f.reach.some((r) => r.can === "unknown") || (f.credentials?.length && !f.reach.length) ? ["what it can reach or change"] : []),
    // Only when it can make a difference.
    ...(f.reach?.length && privacy(f) === null && !power(f) && maybeOpen(openness(f)) ? ["whether what it can read is private"] : []),
  ];
}

export function agentFromFacts(source, f, why) {
  const { startedBy, outsideText } = openness(f);
  const powerful = power(f);
  const readsPrivate = privacy(f);
  const risk = rateAgent({ startedBy, outsideText, powerful, writes: powerful, readsPrivate });
  const reach = shown(f.reach);
  const names = (test) => reach.filter(test).map((r) => r.what).join(", ");
  const [changes, secrets] = [names((r) => r.can === "change"), names((r) => r.secret && r.can !== "change")];
  const harm = [...(changes ? [`change ${changes}`] : []), ...(secrets ? [`use ${secrets}`] : [])].join(" and ");
  const missing = missingFacts(f);

  const flags = [];
  if (risk === "critical") flags.push({ type: "powerful_agent_open_to_anyone", detail: `anyone can start it, and it can ${harm}` });
  if (risk === "high" && powerful) flags.push({ type: "powerful_agent_reads_outside_text", detail: `outsiders' text can reach it, and it can ${harm}` });
  if (readsPrivate && isOpen({ startedBy, outsideText })) {
    const what = names((r) => r.private);
    flags.push({ type: "private_data_open_to_outsiders", detail: `${startedBy === STARTED_BY.anyone ? "anyone can start it" : "outsiders' text can reach it"}, and it can read private data: ${what}` });
  }

  return {
    id: `${source}:agent:${f.id}`,
    source,
    kind: "agent",
    name: f.name ?? f.id,
    status: f.active === false ? "inactive" : "active",
    created_at: null,
    created_by: null,
    grants: [...(f.credentials ?? []).map((c) => `uses:${c}`), ...(f.reach ?? []).map((r) => `${r.can}:${r.group ? `${r.group}:` : ""}${r.what}${r.private ? " (private)" : ""}`)].sort(),
    flags,
    ...(f.last_active ? { activity: { last_active_day: f.last_active } } : {}),
    details: {
      owner: f.owner ?? null,
      purpose: f.purpose ?? null,
      // Compared between scans, like the triggers of a workflow.
      triggers: [`started by: ${startedBy}`, `outsiders' text: ${outsideText === null ? "unknown" : outsideText ? "yes" : "no"}`, ...(f.how ?? [])],
      // Compared too: a fact that is no longer known is a change.
      unknown: missing,
      agents: [{
        job: null,
        risk,
        started_by: startedBy,
        outside_text: outsideText,
        credentials: [...(f.credentials ?? [])],
        reach: reach.map((r) => `${verb(r)} ${r.private ? "private " : ""}${r.what}${r.can === "unknown" ? " (unknown whether it can change it)" : ""}`),
        why: [why, ...(missing.length ? [`not known: ${missing.join("; ")}`] : [])],
      }],
    },
  };
}
