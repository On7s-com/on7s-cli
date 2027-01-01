// n8n collector: which workflows have a model that can use tools, who can start them, which
// credentials they use and what the tools can do. Read-only: it only lists workflows
// (scope workflow:list), never runs or changes one.
//
// Parameters left at their default may be missing from a workflow, and unknown steps are common
// (anyone can write one). Both count as unknown unless n8n's own source settles them.

import { agentFromFacts } from "../engine/index.js";
import { getText, newBudget } from "../http.js";
import { baseAddress, idPart, isMap, plain } from "../source-check.js";

const MAX_PAGES = 200;
const MAX_BYTES = 30_000_000;
export const LIMITS = { ms: 300_000, bytes: 1_000_000_000 };
const EDITORS = "chosen_people";

const shortType = (n) => String(n.type ?? "").split(".").at(-1);
const isExpression = (v) => typeof v === "string" && v.startsWith("=");
const MODEL_STEP = /^(agent|agentTool|openAiAssistant|lm[A-Z].*|chain[A-Z].*|openAi|anthropic|googleGemini)$/;

// ---- Triggers ----

// Who gets past a login setting of a webhook, form, chat or MCP trigger.
function login(value) {
  if (value === undefined || value === "none") return { start: "anyone", outside: true, how: "no login" };
  if (["basicAuth", "headerAuth", "bearerAuth", "jwtAuth"].includes(value)) return { start: EDITORS, outside: undefined, how: "a shared login" };
  if (value === "n8nUserAuth" || value === "n8nOAuth2") return { start: EDITORS, outside: false, how: "an n8n login" };
  return { start: "unknown", outside: undefined, how: "a login setting that could not be read" };
}

const OPEN_INBOX = { start: "anyone", outside: true, how: "a message from anyone" };

function trigger(node) {
  const p = isMap(node.parameters) ? node.parameters : {};
  switch (shortType(node)) {
    case "webhook":
    case "formTrigger":
    case "mcpTrigger":
      return login(p.authentication);
    case "chatTrigger":
      if (isExpression(p.public)) return login(p.public);
      return p.public === true ? login(p.authentication) : { start: EDITORS, outside: false, how: "the chat inside n8n" };
    case "scheduleTrigger":
    case "cron":
    case "interval":
      return { start: "schedule", outside: false, how: "a schedule" };
    case "manualTrigger":
      return { start: EDITORS, outside: false, how: "someone in n8n" };
    case "gmailTrigger":
      // A sender's address can be forged, so the text still can't be trusted.
      return p.filters?.sender ? { start: EDITORS, outside: undefined, how: "mail from chosen senders" } : OPEN_INBOX;
    case "telegramTrigger":
      return p.additionalFields?.chatIds || p.additionalFields?.userIds ? { start: EDITORS, outside: undefined, how: "messages from chosen people" } : OPEN_INBOX;
    case "emailReadImap":
    case "microsoftOutlookTrigger":
    case "whatsAppTrigger":
      return OPEN_INBOX;
    case "slackTrigger":
    case "microsoftTeamsTrigger":
      return { start: "company", outside: undefined, how: "messages in the company's chat" };
    default:
      // Another workflow, an error, or a service this code doesn't know.
      return { start: "unknown", outside: undefined, how: "something On7s can't judge" };
  }
}

// ---- Tools ----

// Some databases have one word for "find and change", so this is checked first.
const ALSO_CHANGES = /(Replace|Update|Delete|Insert|Remove|Upsert|Write|Create)(?![a-z])/;
const READS = /^(get|list|search|read|lookup|find|count|download)(?![a-z])/;
const CHANGES = /^(add|append|archive|clear|complete|copy|create|deactivate|activate|delete|insert|invite|kick|mark|merge|move|patch|post|publish|put|remove|rename|reply|schedule|send|set|share|start|stop|trigger|update|upload|upsert|write)(?![a-z])/;
// Confirmed in n8n's source: what these do when no operation is saved.
const DEFAULTS = { gmailTool: "send", slackTool: "post" };
// Look things up in public places, or only calculate.
// `agentTool` without tools of its own only answers.
const PUBLIC = { agentTool: false, toolCalculator: false, toolThink: false, toolWikipedia: true, toolSerpApi: true, toolSearXng: true, toolWolframAlpha: false };
const INBOXES = /^(gmail|microsoftOutlook|emailRead|telegram|whatsApp|discord|reddit|rssFeed|twitter|zendesk|intercom|freshdesk|helpScout)/;

function operationOf(node) {
  const p = isMap(node.parameters) ? node.parameters : {};
  const type = shortType(node);
  if (type === "toolHttpRequest" || type === "httpRequestTool") {
    const method = p.method ?? p.requestMethod ?? "GET";
    return { name: String(method), can: isExpression(method) ? "unknown" : ["GET", "HEAD", "OPTIONS"].includes(method) ? "read" : "change" };
  }
  const operation = p.operation ?? DEFAULTS[type];
  if (typeof operation !== "string" || isExpression(operation)) return { can: "unknown" };
  return { name: operation, can: ALSO_CHANGES.test(operation) ? "change" : READS.test(operation) ? "read" : CHANGES.test(operation) ? "change" : "unknown" };
}

/** What a tool can do, and whether text from outsiders comes in through it. */
function tool(node) {
  const type = shortType(node);
  const label = plain(node.name ?? type);
  if (Object.hasOwn(PUBLIC, type)) return { reach: { what: label, can: "read", private: false }, outside: PUBLIC[type] };
  if (/^(toolVectorStore|vectorStore)/.test(type)) return { reach: { what: label, can: "read" }, outside: undefined };
  const { name, can } = operationOf(node);
  const what = `${label} (${plain(type.replace(/Tool$/, ""))}${name ? ` ${plain(name)}` : ""})`;
  // Any web request can bring back a page that outsiders wrote.
  const web = type === "toolHttpRequest" || type === "httpRequestTool";
  return { reach: { what, can }, outside: INBOXES.test(type) && can !== "change" ? true : can === "change" && !web ? false : undefined };
}

// Tools that run at the model's own provider. They are a setting of the model, not a step.
const BUILT_IN = {
  webSearch: { can: "read", outside: true }, googleSearch: { can: "read", outside: true }, urlContext: { can: "read", outside: true },
  codeInterpreter: { can: "read", outside: false }, codeExecution: { can: "read", outside: false },
};
function builtInTools(node) {
  if (!MODEL_STEP.test(shortType(node))) return [];
  const label = plain(node.name);
  const tools = node.parameters?.builtInTools;
  // The Anthropic step has them among its options.
  const options = shortType(node) === "anthropic" && isMap(node.parameters?.options) ? node.parameters.options : {};
  const found = [
    ...(isExpression(tools) ? ["tools"] : isMap(tools) ? Object.keys(tools).filter((k) => tools[k]) : []),
    ...["webSearch", "codeExecution"].filter((k) => options[k]),
  ];
  const known = found.map((k) => {
    const t = Object.hasOwn(BUILT_IN, k) ? BUILT_IN[k] : { can: "unknown" };
    return { reach: { what: `${label} (built-in ${plain(k)})`, can: t.can, ...(t.can === "read" ? { private: false } : {}) }, outside: t.outside };
  });
  const assistant = shortType(node) === "openAiAssistant" || (shortType(node) === "openAi" && node.parameters?.resource === "assistant");
  return assistant ? [...known, { reach: { what: `${label} (tools set up at OpenAI)`, can: "unknown" }, outside: undefined }] : known;
}

// Steps that only shape data that is already there.
const HARMLESS = new Set(["set", "if", "switch", "merge", "filter", "noOp", "dateTime", "aggregate", "splitOut", "splitInBatches", "limit", "sort", "summarize", "removeDuplicates", "itemLists", "crypto", "stickyNote", "respondToWebhook"]);
function stepOutside(node) {
  const type = shortType(node);
  // Someone answers a form or calls an address, and what they send goes on to the agent.
  if (type === "wait") return ["webhook", "form"].includes(node.parameters?.resume) ? true : isExpression(node.parameters?.resume) ? undefined : false;
  return HARMLESS.has(type) ? false : INBOXES.test(type) ? true : undefined; // a code step can fetch anything
}

// ---- A workflow ----

// A Map, because the names are free text: one may be called "constructor".
function links(connections, nodes) {
  const [into, out] = [new Map(), new Map()];
  const add = (m, k, v) => (m.has(k) ? m.get(k).push(v) : m.set(k, [v]));
  for (const [from, byType] of Object.entries(isMap(connections) ? connections : {})) {
    if (!nodes.has(from) || !isMap(byType)) continue;
    for (const [type, outputs] of Object.entries(byType))
      for (const c of (Array.isArray(outputs) ? outputs : []).flat())
        if (c && nodes.has(c.node)) {
          add(into, c.node, { type, node: from });
          add(out, from, { type, node: c.node });
        }
  }
  return { into: (n) => into.get(n) ?? [], out: (n) => out.get(n) ?? [] };
}

function walk(start, next) {
  const seen = new Set();
  const todo = [...start];
  while (todo.length) {
    const n = todo.pop();
    if (seen.has(n)) continue;
    seen.add(n);
    todo.push(...next(n));
  }
  return seen;
}

/** The facts of a workflow whose model can choose what to do, and the tools it offers to others. */
export function readWorkflow(w) {
  const list = Array.isArray(w.nodes) ? w.nodes : [];
  // Before n8n had published versions, a workflow started by another one ran without being switched on.
  const calledByOthers = list.some((n) => isMap(n) && n.disabled !== true && ["executeWorkflowTrigger", "errorTrigger"].includes(shortType(n)));
  const live = w.isArchived !== true && (w.activeVersionId === undefined ? w.active === true || calledByOthers : w.activeVersionId !== null);
  // What runs is the published version; `nodes` can be a newer draft.
  const version = live && isMap(w.activeVersion) && Array.isArray(w.activeVersion.nodes) ? w.activeVersion : w;
  if (!Array.isArray(version.nodes)) return { unreadable: true };
  const nodes = new Map(version.nodes.filter((n) => isMap(n) && n.name).map((n) => [n.name, n]));
  // A step that is switched off still passes on what it gets, so the path through it counts.
  const on = (name) => nodes.get(name).disabled !== true;
  const { into, out } = links(version.connections, nodes);
  const typeOf = (name) => shortType(nodes.get(name));
  const plugged = (name) => into(name).filter((l) => l.type.startsWith("ai_") && on(l.node));

  const toolsOf = (name) => plugged(name).filter((l) => l.type === "ai_tool").map((l) => l.node);
  const isAgent = (name) => on(name) && typeOf(name) !== "mcpTrigger"
    && (toolsOf(name).length > 0 || builtInTools(nodes.get(name)).length > 0 && !out(name).some((l) => l.type.startsWith("ai_")) || plugged(name).some((l) => builtInTools(nodes.get(l.node)).length > 0));
  const agents = [...nodes.keys()].filter(isAgent);

  // Tools offered to models elsewhere, without an agent of our own.
  const offers = [...nodes.keys()].filter((n) => on(n) && typeOf(n) === "mcpTrigger" && toolsOf(n).length)
    .map((n) => ({ tools: toolsOf(n).map((t) => tool(nodes.get(t)).reach.what).sort(), ...trigger(nodes.get(n)) }));
  if (!agents.length) return { live, offers, usesModel: [...nodes.keys()].some((n) => on(n) && MODEL_STEP.test(typeOf(n))) };

  // Everything plugged into the agents: tools, agents used as tools, models and memory.
  const parts = walk(agents, (n) => plugged(n).map((l) => l.node));
  const tools = [...parts].filter((n) => out(n).some((l) => l.type === "ai_tool" && parts.has(l.node)));

  // An agent used as a tool is started by what uses it.
  const hosts = walk(agents, (n) => out(n).filter((l) => l.type === "ai_tool" && on(l.node)).map((l) => l.node));
  const before = walk(hosts, (n) => into(n).filter((l) => l.type === "main").map((l) => l.node));
  const isStart = (n) => typeOf(n) === "mcpTrigger" || (!parts.has(n) && !into(n).some((l) => l.type === "main"));
  const starts = [...before].filter((n) => on(n) && isStart(n)).map((n) => ({ name: plain(n), type: plain(typeOf(n)), ...trigger(nodes.get(n)) }));
  const steps = [...before].filter((n) => on(n) && !isStart(n) && !parts.has(n));

  const usedTools = [...tools.filter((n) => !(isAgent(n) && typeOf(n) === "agentTool")).map((n) => tool(nodes.get(n))), ...[...parts].flatMap((n) => builtInTools(nodes.get(n)))];
  const outside = [...starts.map((s) => s.outside), ...steps.map((n) => stepOutside(nodes.get(n))), ...usedTools.map((t) => t.outside)];
  const mostOpen = ["anyone", "unknown", "company", EDITORS, "schedule"].find((s) => starts.some((x) => x.start === s)) ?? "unknown";

  const credentials = [...parts].flatMap((n) => Object.entries(isMap(nodes.get(n).credentials) ? nodes.get(n).credentials : {}))
    .map(([type, c]) => (typeof c?.name === "string" && plain(c.name)) || plain(type) || "unnamed credential");
  const owners = (Array.isArray(w.shared) ? w.shared : []).filter((s) => s?.role === "workflow:owner").map((s) => s.project?.name).filter((n) => typeof n === "string" && n.trim());

  return {
    live,
    offers,
    starts,
    facts: {
      name: typeof w.name === "string" ? plain(w.name) || undefined : undefined,
      active: live,
      owner: owners[0] && plain(owners[0]),
      started_by: mostOpen,
      outside_text: outside.includes(true) ? true : outside.includes(undefined) || !starts.length ? undefined : false,
      credentials: [...new Set(credentials)].sort(),
      reach: usedTools.map((t) => t.reach).sort((a, b) => (a.what < b.what ? -1 : a.what > b.what ? 1 : 0)),
    },
    draftOnly: live && version === w && w.activeVersionId !== undefined && w.activeVersionId !== w.versionId,
  };
}

// ---- The service ----

// Page by page, so that only what we keep stays in memory.
async function* listWorkflows(url, key, fetchImpl, limits) {
  const budget = newBudget(limits);
  const base = baseAddress(url, "N8N_URL");
  const start = new URL(`${base.origin}${base.pathname.replace(/\/+$/, "").replace(/\/api\/v1$/, "")}/api/v1/workflows`);
  start.searchParams.set("limit", "100");
  start.searchParams.set("excludePinnedData", "true"); // pinned data is real data; we don't want it
  const seen = new Set();
  let cursor = "";
  do {
    if (seen.has(cursor) || seen.size >= MAX_PAGES) throw new Error("n8n's list of workflows does not end");
    seen.add(cursor);
    const page = new URL(start);
    if (cursor) page.searchParams.set("cursor", cursor);
    const { text } = await getText(page, { "X-N8N-API-KEY": key, accept: "application/json" }, { fetchImpl, quiet: true, budget, maxBytes: MAX_BYTES });
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error("n8n's answer is not JSON; check N8N_URL");
    }
    if (!Array.isArray(body?.data)) throw new Error("n8n's answer has no list of workflows");
    yield* body.data;
    cursor = body.nextCursor ? String(body.nextCursor) : "";
  } while (cursor);
}

export async function collectN8n({ url, apiKey, fetchImpl, limits = LIMITS } = {}) {
  const identities = [];
  const seen = new Set();
  let [modelOnly, off, drafts] = [0, 0, 0];
  for await (const w of listWorkflows(url, apiKey, fetchImpl, limits)) {
    if (!isMap(w) || (typeof w.id !== "string" && typeof w.id !== "number") || w.id === "") throw new Error("n8n listed a workflow without an id");
    const id = idPart(w.id);
    if (seen.has(id)) continue; // the list moved while it was read
    seen.add(id);
    const { facts, starts, usesModel, unreadable: failed, draftOnly, offers, live } = readWorkflow(w);
    if (failed) throw new Error(`n8n did not return the steps of workflow ${id}`);
    if (usesModel) modelOnly++;
    if (facts && !live) off++;
    if (offers.length) {
      const open = offers.filter((o) => o.start === "anyone");
      const names = [...new Set(open.flatMap((o) => o.tools))].sort().join(", ");
      identities.push({
        id: `n8n:gateway:${id}`, source: "n8n", kind: "tool_gateway", name: (typeof w.name === "string" && plain(w.name)) || id,
        status: live ? "active" : "inactive", created_at: null, created_by: null,
        grants: [...new Set(offers.flatMap((o) => o.tools))].sort().map((t) => `tool:${t}`),
        flags: open.length ? [{ type: "tools_open_to_anyone", detail: `it needs no login, and gives access to ${names}` }] : [],
        details: { login: [...new Set(offers.map((o) => o.how))].sort().join("; ") },
      });
    }
    if (draftOnly) drafts++;
    if (!facts) continue;
    const agent = agentFromFacts("n8n", { id, ...facts }, starts.length ? `n8n workflow started by ${starts.map((s) => `${s.name}: ${s.how}`).join("; ")}` : "n8n workflow without a trigger that leads to the agent");
    agent.details.triggers = [...agent.details.triggers, ...starts.map((s) => `${s.type} ${s.name}: ${s.how}`).sort()];
    identities.push(agent);
  }
  identities.sort((a, b) => (a.id < b.id ? -1 : 1));
  return {
    source: "n8n",
    identities,
    removedWhy: () => "The workflow is gone, its agent was removed, or the key can no longer see it.",
    context: {
      notes: [
        "workflows that the owner of the n8n key can't see; use a key of the n8n owner or an admin",
        "what the fixed steps around an agent do; only its tools count as its reach",
        "when a workflow last ran",
        ...(modelOnly ? [`${modelOnly} ${modelOnly === 1 ? "workflow uses" : "workflows use"} a model without tools, so ${modelOnly === 1 ? "it is" : "they are"} not counted as agents`] : []),
        ...(off ? [`${off} ${off === 1 ? "workflow" : "workflows"} with an agent that ${off === 1 ? "is" : "are"} switched off, so not counted as active agents`] : []),
        ...(drafts ? [`the published version of ${drafts} ${drafts === 1 ? "workflow" : "workflows"}: n8n returned only the latest draft`] : []),
      ],
    },
  };
}
