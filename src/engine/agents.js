// Sorts everything the scan found into five levels. An agent is software where a model
// chooses actions, using credentials, on some trigger. A key or a bot alone is evidence,
// not an agent. Works from snapshots only, so it needs no provider access.

import { OPENNESS, STARTED_BY } from "./levels.js";
import { suggestClaims } from "./declared.js";
import { RISKS } from "./risk.js";

const worst = (risks) => RISKS.find((r) => risks.includes(r)) ?? "unknown";
const unique = (list) => [...new Set(list)];

const AI_APPS = new Set([
  "claude", "chatgpt-codex-connector", "openai-codex", "gemini-code-assist", "copilot-swe-agent", "cursor",
  "coderabbitai", "devin-ai-integration", "sourcery-ai", "qodo-merge-pro", "greptile-apps", "sweep-ai", "openhands-ai",
]);
const AI_NAME = /\b(ai|llm|gpt|chatgpt|claude|openai|anthropic|gemini|copilot|codex)\b/i;

// The agent paths known for one identity.
function pathsOf(identity) {
  if (identity.details?.agents) return identity.details.agents;
  // A workflow agent stored before paths existed, or a claimed key or bot: what it can
  // reach is known, who starts it is not.
  return [{
    job: null, risk: "unknown", started_by: STARTED_BY.unknown, outside_text: null,
    credentials: [], reach: identity.grants ?? [], why: [],
  }];
}

function describePaths(paths) {
  return {
    risk: worst(paths.map((p) => p.risk)),
    started_by: OPENNESS.find((s) => paths.some((p) => p.started_by === s)) ?? STARTED_BY.unknown,
    // null: at least one path does not say.
    outside_text: paths.some((p) => p.outside_text) || (paths.some((p) => p.outside_text === null) ? null : false),
    credentials: unique(paths.flatMap((p) => p.credentials)),
    reach: unique(paths.flatMap((p) => p.reach)),
  };
}

const ownerOf = ({ kind, details }) => {
  const [owner, purpose] = kind === "agent" ? [details?.owner ?? null, details?.purpose ?? null] : [null, null];
  return { level: owner && purpose ? "confirmed" : "likely", owner, purpose };
};

export function classify(identities, agentsDoc = null) {
  const active = identities.filter((i) => i.status === "active");
  const byId = new Map(active.map((i) => [i.id, i]));
  const out = { agents: [], ai_credentials: [], related: [], other: [], suggested_links: [] };
  const placed = new Set();

  // A person saying "this is an agent, I own it, it does X" is the strongest evidence.
  for (const declared of agentsDoc?.agents ?? []) {
    const found = (declared.identities ?? []).filter((id) => byId.has(id) && !placed.has(id));
    if (!declared.owner || !declared.purpose || !found.length) continue;
    for (const id of found) placed.add(id);
    const members = found.map((id) => byId.get(id));
    const withPaths = members.filter((i) => i.details?.agents?.length);
    out.agents.push({
      name: declared.name ?? declared.id,
      level: "confirmed",
      owner: declared.owner,
      purpose: declared.purpose,
      evidence: found,
      ...describePaths((withPaths.length ? withPaths : members).flatMap(pathsOf)),
      why: [`claimed by ${declared.owner}`, ...withPaths.flatMap((i) => i.details.agents.flatMap((a) => a.why))],
    });
  }

  for (const s of suggestClaims(active, agentsDoc))
    if (s.identities.length > 1) out.suggested_links.push({ ids: s.identities, confidence: s.confidence, why: s.reasons });
  const linked = new Set(out.suggested_links.flatMap((s) => s.ids));

  for (const i of active) {
    if (placed.has(i.id)) continue;
    const put = (level, why) => out[level].push({ id: i.id, name: i.name, why });
    switch (i.kind) {
      case "agent": // from any source that says itself what is an agent
      case "workflow_agent":
      case "repo_agent": // an agent framework in the code: the agent exists, who starts it and what it reaches is for its owner to say
        for (const p of pathsOf(i))
          out.agents.push({
            name: p.job ? `${i.name} / ${p.job}` : i.name,
            // The source itself can name an owner and purpose, as agents.json does.
            ...ownerOf(i), evidence: [i.id],
            ...(i.details?.suggested_owners?.length ? { suggested_owners: i.details.suggested_owners } : {}),
            ...describePaths([p]), why: p.why,
          });
        break;
      case "workflow_model_use": put("related", "a workflow that calls a model or installs an agent tool, but does not show an agent running"); break;
      case "repo_model_use": put("related", "code that calls a model, with no agent framework; claim it if an agent acts on the answers"); break;
      case "repo_agent_config": put("related", "settings for coding agents that people run"); break;
      case "tool_gateway": put("related", "gives tools to agents; not an agent itself"); break;
      case "api_key": put("ai_credentials", "gives access to a model; no agent seen using it"); break;
      case "app_installation":
        if (AI_APPS.has(i.name)) put("related", "a known AI app; installing it does not show an agent running");
        else put("other", "no sign of AI");
        break;
      default:
        if (linked.has(i.id)) put("related", "may belong with another identity; see suggested links");
        else if (AI_NAME.test(i.name)) put("related", "its name suggests AI");
        else put("other", "no sign of AI");
    }
  }

  out.agents.sort((a, b) => RISKS.indexOf(a.risk) - RISKS.indexOf(b.risk) || a.name.localeCompare(b.name));
  return out;
}

export function agentLine(a) {
  const who = a.started_by === STARTED_BY.unknown ? "who can start it is unknown" : a.started_by === STARTED_BY.schedule ? "runs on a schedule" : `started by ${a.started_by}`;
  const outside = a.outside_text === null ? "; whether outsiders' text can reach it is unknown"
    : a.outside_text && a.started_by !== STARTED_BY.anyone ? "; outsiders' text can reach it" : "";
  return `${who}${outside} → ${a.credentials.join(", ") || "no credentials seen"} → ${a.reach.join("; ") || "nothing seen"}`;
}
