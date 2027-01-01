// The numbers and paths an executive view needs, worked out from what the engine already
// concluded. Pure: the CLI report and the web app show the same figures.

import { STARTED_BY } from "./levels.js";
import { fixFor } from "./fixes.js";

const SERIOUS = new Set(["critical", "high"]);

// `inventory` comes from classify(), `findings` are the open findings (type, severity, identity),
// `blindSpots` is how many things the scan could not read.
/** @param {{ inventory: any, findings?: Array<{ type: string, severity?: string, identity?: string }>, blindSpots?: number }} input */
export function posture({ inventory, findings = [], blindSpots = 0 }) {
  const agents = inventory.agents;
  const total = agents.length + inventory.ai_credentials.length;
  const owned = agents.filter((a) => a.owner).length;
  const count = (type) => findings.filter((f) => f.type === type).length;
  return {
    ownership: { owned, total, pct: total ? Math.round((owned / total) * 100) : null },
    attack_paths: agents.filter((a) => SERIOUS.has(a.risk)).length,
    unknown_risk: agents.filter((a) => a.risk === "unknown").length,
    orphaned: {
      creator_gone: count("creator_not_in_org"),
      org_wide: count("org_wide_scope"),
      scope_exceeded: count("scope_exceeded"),
    },
    serious_findings: findings.filter((f) => SERIOUS.has(f.severity)).length,
    blind_spots: blindSpots,
  };
}

const TONE_FOR_START = {
  [STARTED_BY.anyone]: ["Anyone can start it", "danger"],
  [STARTED_BY.company]: ["People in the company", "warn"],
  [STARTED_BY.chosen]: ["Chosen people", "ok"],
  [STARTED_BY.schedule]: ["A schedule", "ok"],
  [STARTED_BY.unknown]: ["Unknown who starts it", "unknown"],
};

// Trigger → Agent → Credentials → Reach, each with a tone: danger, warn, ok or unknown.
/** @param {any} a */
export function agentPath(a) {
  const [start, startTone] = TONE_FOR_START[a.started_by] ?? [`Started by ${a.started_by}`, "warn"];
  const outside = a.outside_text === null ? "outsiders' text: unknown" : a.outside_text && a.started_by !== STARTED_BY.anyone ? "outsiders' text can reach it" : null;
  const trigger = {
    sub: null,
    label: "Trigger",
    text: [start, outside].filter(Boolean).join("; "),
    tone: a.outside_text && startTone !== "danger" ? "danger" : startTone === "ok" && a.outside_text === null ? "unknown" : startTone,
  };
  const creds = { sub: null, label: "Credentials", text: a.credentials.join(", ") || "none seen", tone: a.credentials.length ? "warn" : "unknown" };
  const reach = {
    sub: null,
    label: "Reach",
    text: a.reach.join("; ") || "nothing seen",
    tone: SERIOUS.has(a.risk) ? "danger" : a.reach.length ? (a.risk === "low" ? "ok" : "warn") : "unknown",
  };
  return [trigger, { label: "Agent", text: a.name, tone: a.owner ? "ok" : "warn", sub: `${a.level}, ${a.owner ?? "no owner"}` }, creds, reach];
}

// The steps that apply to one agent: one fix per type of finding on its evidence.
/** @param {any} a @param {Array<{ type: string, identity?: string }>} [findings] */
export function agentFixes(a, findings = []) {
  const ids = new Set(a.evidence ?? []);
  const types = [...new Set(findings.filter((f) => ids.has(f.identity)).map((f) => f.type))];
  return types.map((type) => ({ type, ...fixFor(type) }));
}
