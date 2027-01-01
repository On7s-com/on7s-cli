// Reads a GitHub Actions workflow and answers, for each job that runs an AI agent:
// who can start it, can outsiders' text reach it, which credentials does it hold,
// and what can it reach. Pure functions; the job is the boundary, because steps in one
// job share a machine and different jobs do not.
//
// Where a workflow does not give a clear answer, these functions pick "unknown" or the
// more open reading. They look inside actions stored in the same repository, but not inside
// scripts, or actions and workflows stored elsewhere.

import { posix } from "node:path";
import { parse } from "yaml";
import { OPENNESS, STARTED_BY } from "../engine/levels.js";
import { rateAgent } from "../engine/risk.js";

const CLAUDE_ACTION = "anthropics/claude-code-action";
const CODEX_ACTION = "openai/codex-action";
const AGENT_ACTIONS = new Set([
  CLAUDE_ACTION, "anthropics/claude-code-base-action", "anthropics/claude-code-security-review",
  CODEX_ACTION, "google-github-actions/run-gemini-cli",
]);

// Actions that refuse to run for people without write access, and the inputs that lift it.
const GATE_BYPASS = {
  [CLAUDE_ACTION]: ["allowed_non_write_users", "allowed_bots"],
  [CODEX_ACTION]: ["allow-users"],
};

// A command counts only when it hands work to the agent. Naming, installing or testing the
// tool does not: companies that build these tools do that in their own workflows.
//
// Each rule looks at one command at a time and searches it a fixed number of times, so a
// hostile file cannot make the scan hang.
const NOT_A_TASK = String.raw`(?![ \t]+(?:--version|-v|--help|-h|plugin|mcp|config|doctor|update|install|login|logout|auth)\b)`;
const after = (command, re) => {
  const m = re.exec(command);
  return m ? command.slice(m.index + m[0].length) : null;
};
// `tool ... argument`
const runs = (tool, args) => {
  const start = new RegExp(String.raw`(?:^|[\s"'\`(])${tool}(?=[ \t])`);
  const argument = new RegExp(String.raw`[ \t](?:${args})(?![\w-])`);
  return ({ command }) => argument.test(after(command, start) ?? "");
};
// `... | tool`, which reads its task from the pipe
const piped = (tool) => {
  const start = new RegExp(String.raw`^[ \t]*${tool}(?![\w./-])${NOT_A_TASK}`);
  return ({ command, fromPipe }) => fromPipe && start.test(command);
};
// `npx package`, and the same for other package managers
const LAUNCHER = /\b(?:npx|bunx|pnpx|(?:pnpm|yarn)[ \t]+dlx|bun[ \t]+x)\b/;
const launched = (pkg) => {
  const name = new RegExp(String.raw`${pkg}(?:@[\w.-]+)?(?=[\s"']|$)${NOT_A_TASK}`);
  return ({ command }) => name.test(after(command, LAUNCHER) ?? "");
};
const AGENT_COMMANDS = [
  [launched("@anthropic-ai/claude-code"), "claude-code (npm)"],
  [runs("claude", "-p|--print|--dangerously-skip-permissions"), "claude -p"],
  [piped("claude"), "claude (piped)"],
  [launched("@openai/codex"), "codex (npm)"],
  [runs("codex", "exec"), "codex exec"],
  [launched("@google/gemini-cli"), "gemini-cli (npm)"],
  [runs("gemini", "-p|--prompt|-y|--yolo|--approval-mode"), "gemini -p"],
  [({ command }) => /(?:^|[\s"'`(])gemini[ \t]+["'$]/.test(command), "gemini"],
  [piped("gemini"), "gemini (piped)"],
  [runs("aider", "-m|--message|--msg|-f|--message-file|--yes|--yes-always"), "aider"],
  [({ command }) => /(?:^|[\s"'`(])goose[ \t]+run(?![\w-])/.test(command), "goose run"],
];
const PACKAGE_MANAGER = /\b(?:npm|pnpm|yarn|bun)\b/;
const INSTALL = /[ \t](?:install|i|add)(?=[ \t])/;
const AGENT_PACKAGE = /@anthropic-ai\/claude-code(?![\w/-])|@openai\/codex(?![\w/-])|@google\/gemini-cli(?![\w/-])/g;
const installedAgents = ({ command }) => (after(after(command, PACKAGE_MANAGER) ?? "", INSTALL) ?? "").match(AGENT_PACKAGE) ?? [];

// Splits a script into commands. Quotes are not followed: an apostrophe in a text would
// otherwise hide everything after it.
function readCommands(script) {
  const parts = script.split(/([\n;&|]+)/);
  return parts.filter((_, i) => i % 2 === 0).map((command, i) => ({ command, fromPipe: parts[2 * i - 1] === "|" }));
}

// Text that is only printed. Kept when it contains a command substitution, which does run.
const PRINTED = /\b(?:echo|printf)[ \t]+(?:-\w+[ \t]+)*(?:"(?:(?!\$\()[^"`\\]|\\.)*"|'[^']*')/g;
const REUSABLE_AGENT_WORKFLOW = /\/\.github\/workflows\/[^/]*(claude|codex|gemini|aider|agent|llm|ai-)/i;
const MODEL_KEY =
  /^(ANTHROPIC_API_KEY|CLAUDE_API_KEY|CLAUDE_CODE_OAUTH_TOKEN|OPENAI_API_KEY|AZURE_OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|MISTRAL_API_KEY|GROQ_API_KEY|OPENROUTER_API_KEY|.*_LLM_.*KEY)$/;

// Events that anyone can cause in a public repository. The run gets the repository's own
// secrets and token. `pull_request` is not here: runs from forks get neither.
const OUTSIDER_TRIGGERS = new Set([
  "pull_request_target", "issue_comment", "issues", "pull_request_review_comment",
  "pull_request_review", "discussion", "discussion_comment",
]);
const INSIDER_TRIGGERS = new Set([
  "push", "pull_request", "workflow_dispatch", "repository_dispatch", "release", "create", "delete",
  "deployment", "deployment_status", "label", "milestone", "merge_group", "registry_package",
]);

const mostOpen = (list) => OPENNESS.find((s) => list.includes(s)) ?? STARTED_BY.unknown;

const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const asMap = (v) => (isMap(v) ? v : {});
const text = (v) => (typeof v === "string" ? v : "");

// ---- reading ----

function readTriggers(on) {
  if (typeof on === "string") return [on];
  if (Array.isArray(on)) return on.filter((t) => typeof t === "string").sort();
  return Object.keys(asMap(on)).sort();
}

function readPermissions(value) {
  if (value === undefined) return { declared: false };
  if (value === "read-all" || value === "write-all") return { declared: true, all: value, scopes: {} };
  const scopes = {};
  for (const [k, v] of Object.entries(asMap(value))) if (v === "read" || v === "write" || v === "none") scopes[k] = v;
  return { declared: true, all: null, scopes };
}

const secretNames = (s) => [
  ...[...s.matchAll(/\bsecrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]),
  ...[...s.matchAll(/\bsecrets\[\s*['"]([A-Za-z0-9_]+)['"]\s*\]/g)].map((m) => m[1]),
  ...(/\btoJSON\(\s*secrets\s*\)/i.test(s) ? ["inherit"] : []),
];

// Every secret under `node`. A secret passed as a model key is one, whatever its name.
function readSecrets(node, secrets, modelKeys, key = "") {
  if (typeof node === "string") {
    for (const name of secretNames(node)) {
      secrets.add(name);
      if (MODEL_KEY.test(name) || MODEL_KEY.test(key.toUpperCase().replaceAll("-", "_"))) modelKeys.add(name);
    }
  } else if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node)) readSecrets(v, secrets, modelKeys, Array.isArray(node) ? key : k);
  }
}

const readScript = (s) => text(s).replace(/^[ \t]*#.*$/gm, "").replace(/\\\r?\n/g, " ");

// Does a script fetch what people wrote in issues? Looking up numbers or labels does not count.
function readsIssueText(step) {
  const github = text(asMap(step.with).script);
  if (/\bissues\.(?:listForRepo|get|listComments|listCommentsForRepo)\b/.test(github) && /\.body\b/.test(github)) return true;
  return readScript(step.run).split("\n").some((line) => {
    if (/\s--author\b/.test(line)) return false;
    const fields = /\s(?:--json|--jq|-q)[ =]/.test(line);
    const wantsText = /\b(?:body|comments)\b/.test(line);
    if (/\bgh[ \t]+issue[ \t]+view\b/.test(line)) return !fields || wantsText;
    if (/\bgh[ \t]+issue[ \t]+list\b/.test(line)) return fields && wantsText;
    return /\/issues\b/.test(after(line.split("|")[0], /\bgh[ \t]+api\b/) ?? "") && !/\s(?:-X|--method|-f|-F|--field|--raw-field|--input)\b/.test(line) && (!fields || wantsText);
  });
}

// Inputs that name a pull request or issue, such as `pr_number`. A switch such as `create_pr` does not.
const THREAD = "(?:pr|pull(?:[-_]?request)?|issue|discussion)";
const THREAD_INPUT = new RegExp(`^(?:${THREAD}|(?:.*[-_])?${THREAD}[-_]?(?:number|num|no|nr|id|url|link))$`, "i");

// Is the job told which pull request or issue to work on? Whoever starts it is trusted, but an
// outsider may have written what it points at.
function readsChosenThread(job, on) {
  const declared = Object.assign({}, ...["workflow_dispatch", "workflow_call"].map((t) => asMap(asMap(asMap(on)[t]).inputs)));
  const used = [...JSON.stringify(job).matchAll(/\binputs(?:\.([\w-]+)|\[\s*'([\w-]+)'\s*\])/g)].map((m) => m[1] ?? m[2]);
  return used.some((name) => THREAD_INPUT.test(name) && asMap(declared[name]).type !== "boolean");
}

// Other steps that trade the job's identity token for access to a cloud account.
const usesCloudLogin = (step) => {
  const inputs = asMap(step.with);
  return Boolean(inputs["role-to-assume"] || inputs.workload_identity_provider || text(step.uses).startsWith("azure/login@"));
};

// ---- actions stored in the same repository ----

const MAX_STEPS = 1000; // per job, once the steps of its local actions are counted
const MAX_VALUE = 10000;
const INSTALL_SCRIPT = /\bclaude\.ai\/install\.(?:sh|ps1)\b/;
const PROMPT_INPUT = /(?:^|[-_])prompt(?:$|[-_])/i;

// The folder of a local action (`uses: ./path`), or null. "." is the repository's root.
function localFolder(step) {
  const uses = text(step.uses);
  return /^\.(?:\/|$)/.test(uses) ? posix.normalize(uses).replace(/\/+$/, "") : null;
}

const stepsOf = (node) => (Array.isArray(node.steps) ? node.steps : []).filter(isMap);

function parseMap(source) {
  try {
    return asMap(parse(source, { merge: true, logLevel: "error" }));
  } catch {
    return null;
  }
}

// Folders of the local actions that a workflow or action file uses, so they can be read first.
export function localActions(source) {
  const doc = parseMap(source) ?? {};
  const steps = [...Object.values(asMap(doc.jobs)).filter(isMap).flatMap(stepsOf), ...stepsOf(asMap(doc.runs))];
  return [...new Set(steps.map(localFolder).filter(Boolean))].sort();
}

// Puts the values an action was called with where the action uses them. An expression that
// does more than name one input is left as it is, and later read as unknown.
function fillInputs(node, inputs) {
  if (typeof node === "string") {
    const filled = node.replace(/\$\{\{\s*inputs\.([\w-]+)\s*\}\}/g, (_, name) => String(inputs[name.toLowerCase()] ?? ""));
    return filled.length > MAX_VALUE ? node : filled;
  }
  if (Array.isArray(node)) return node.map((v) => fillInputs(v, inputs));
  return isMap(node) ? Object.fromEntries(Object.entries(node).map(([k, v]) => [k, fillInputs(v, inputs)])) : node;
}

// What one step shows by itself: agents it runs, and agent tools it installs.
function readStep(step, repo) {
  const agents = [];
  const installs = [];
  const action = localFolder(step) === "." ? repo : text(step.uses).split("@")[0];
  if (AGENT_ACTIONS.has(action)) agents.push({ signal: `action:${action}`, step: { action, with: asMap(step.with) } });
  const script = readScript(step.run).replace(PRINTED, "echo");
  for (const c of readCommands(script)) {
    installs.push(...installedAgents(c).map((pkg) => `installs:${pkg}`));
    for (const [gives, label] of AGENT_COMMANDS) if (gives(c)) agents.push({ signal: `command:${label}`, step: { command: label } });
  }
  return { step, agents, installs, installsAgent: installs.length > 0 || INSTALL_SCRIPT.test(script) };
}

// Every step a job runs, including those inside the repository's own actions.
// `actions` holds the source of each local action by folder. `job.unread` collects what could not be followed.
function readSteps(steps, { repo, actions }, job, parents = []) {
  const found = [];
  for (const step of steps) {
    if (++job.count > MAX_STEPS) {
      job.unread.add(`more than ${MAX_STEPS} steps, the rest was not checked`);
      break;
    }
    const own = readStep(step, repo);
    found.push(own);
    const folder = localFolder(step);
    if (!folder || own.agents.length || parents.includes(folder)) continue;
    if (!actions.has(folder)) {
      job.unread.add(`the action ${text(step.uses)} was not found in this repository, not checked`);
      continue;
    }
    const action = parseMap(actions.get(folder));
    if (!action) {
      job.unread.add(`the action ${text(step.uses)} is not valid YAML, not checked`);
      continue;
    }
    const inputs = {};
    for (const [k, v] of Object.entries(asMap(action.inputs))) inputs[k.toLowerCase()] = asMap(v).default;
    for (const [k, v] of Object.entries(asMap(step.with))) inputs[k.toLowerCase()] = v;
    const inside = readSteps(stepsOf(asMap(action.runs)).map((s) => fillInputs(s, inputs)), { repo, actions }, job, [...parents, folder]);
    // An action that installs an agent and takes a prompt runs that agent, even when it does so
    // in a script that is not read. One that only installs it does not.
    if (!inside.some((s) => s.agents.length) && inside.some((s) => s.installsAgent) &&
        Object.keys(asMap(action.inputs)).some((k) => PROMPT_INPUT.test(k)))
      own.agents.push({ signal: `action:./${folder === "." ? "" : folder}`, step: { action: `./${folder}`, with: inputs } });
    else if (inside.some((s) => s.agents.length)) job.through.add(text(step.uses));
    found.push(...inside);
  }
  return found;
}

function readJob(id, job, workflow, triggers, options) {
  const signals = new Set();
  const installs = new Set();
  const agentSteps = [];
  const progress = { count: 0, unread: new Set(), through: new Set() };
  const read = readSteps(stepsOf(job), options, progress);
  const steps = read.map((r) => r.step);
  for (const r of read) {
    for (const i of r.installs) installs.add(i);
    for (const agent of r.agents) {
      if (agent.step.command && signals.has(agent.signal)) continue;
      signals.add(agent.signal);
      agentSteps.push(agent.step);
    }
  }
  const callsWorkflow = text(job.uses).split("@")[0];
  if (REUSABLE_AGENT_WORKFLOW.test(callsWorkflow)) {
    signals.add(`reusable:${callsWorkflow}`);
    agentSteps.push({ reusable: callsWorkflow });
  }

  const secrets = new Set();
  const modelKeys = new Set();
  readSecrets(workflow.env, secrets, modelKeys);
  readSecrets(job, secrets, modelKeys);
  readSecrets(steps, secrets, modelKeys);
  if (callsWorkflow && job.secrets === "inherit") secrets.add("inherit");

  return {
    id,
    isAgent: signals.size > 0,
    usesModel: signals.size > 0 || modelKeys.size > 0 || installs.size > 0,
    signals: [...signals, ...installs, ...[...modelKeys].map((s) => `secret:${s}`)].sort(),
    agentSteps,
    through: [...progress.through].sort(),
    unread: [...progress.unread].sort(),
    readsIssues: steps.some(readsIssueText),
    readsChosenThread: readsChosenThread(job, workflow.on),
    cloudLogin: steps.some(usesCloudLogin),
    secrets: [...secrets].sort(),
    modelKeys: [...modelKeys].sort(),
    // A job's own permissions replace the workflow's; they are not added to them.
    permissions: readPermissions(job.permissions !== undefined ? job.permissions : workflow.permissions),
    condition: text(job.if),
    triggers,
  };
}

// `repo` is the full name of the repository the file is in; `actions` maps the folder of each
// action stored there to its source.
export function scanWorkflow(source, { repo = "", actions = new Map() } = {}) {
  const workflow = parseMap(source);
  if (!workflow)
    return { error: "not valid YAML", isAgent: false, usesModel: false, jobs: [], unread: [], signals: [], secrets: [], triggers: [], permissions: { declared: false } };
  const triggers = readTriggers(workflow.on);
  const jobs = Object.entries(asMap(workflow.jobs))
    .filter(([, job]) => isMap(job))
    .map(([id, job]) => readJob(id, job, workflow, triggers, { repo, actions }));

  const agents = jobs.filter((j) => j.isAgent);
  const models = jobs.filter((j) => j.usesModel);
  // Grants describe the jobs that use AI, not every job in the file.
  const relevant = agents.length ? agents : models.length ? models : jobs;
  const union = (pick) => [...new Set(relevant.flatMap(pick))].sort();
  return {
    isAgent: agents.length > 0,
    usesModel: models.length > 0,
    jobs,
    unread: [...new Set(jobs.flatMap((j) => j.unread))].sort(),
    triggers,
    signals: agents.length || models.length ? union((j) => j.signals) : [],
    secrets: union((j) => j.secrets),
    permissions: mergePermissions(relevant.map((j) => j.permissions)),
  };
}

function mergePermissions(list) {
  const scopes = {};
  const rank = { none: 0, read: 1, write: 2 };
  for (const p of list)
    for (const [k, v] of Object.entries(p.scopes ?? {})) if (!(k in scopes) || rank[v] > rank[scopes[k]]) scopes[k] = v;
  const alls = list.map((p) => p.all);
  return {
    declared: list.length > 0 && list.every((p) => p.declared),
    all: alls.includes("write-all") ? "write-all" : alls.includes("read-all") ? "read-all" : null,
    scopes,
  };
}

export function workflowGrants({ permissions, secrets }) {
  const grants = [];
  if (!permissions.declared) grants.push("token:default");
  if (permissions.all) grants.push(`token:${permissions.all}`);
  for (const [k, v] of Object.entries(permissions.scopes ?? {})) if (v !== "none") grants.push(`token:${k}:${v}`);
  for (const s of secrets) if (s !== "GITHUB_TOKEN") grants.push(`secret:${s}`);
  return grants.sort();
}

// ---- who can start it ----

// Splits on `op` outside quotes and parentheses, then drops wrapping parentheses.
function split(expr, op) {
  const parts = [];
  let depth = 0, quoted = false, start = 0;
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i];
    if (c === "'") quoted = !quoted;
    if (quoted) continue;
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (depth === 0 && expr.startsWith(op, i)) {
      parts.push(expr.slice(start, i));
      start = i + op.length;
      i = start - 1;
    }
  }
  parts.push(expr.slice(start));
  return parts.map(unwrap);
}
function unwrap(s) {
  let out = s.trim();
  while (out.startsWith("(") && out.endsWith(")")) {
    let depth = 0;
    let closesEarly = false;
    for (let i = 0; i < out.length - 1; i++) {
      if (out[i] === "(") depth++;
      if (out[i] === ")") depth--;
      if (depth === 0) closesEarly = true;
    }
    if (closesEarly) break;
    out = out.slice(1, -1).trim();
  }
  return out;
}

const EVENT_IS = /^github\.event_name\s*==\s*'([a-z_]+)'$/;
const PERSON = String.raw`github\.(?:actor|triggering_actor|event\.sender\.login|event\.(?:comment|issue|pull_request|review)\.user\.login)`;
const ROLE = String.raw`github\.event\.(?:comment|issue|pull_request|review|discussion)\.author_association`;
const OPEN_ROLES = /'"?(?:NONE|CONTRIBUTOR|FIRST_TIME_CONTRIBUTOR|FIRST_TIMER|MANNEQUIN)"?'|"(?:NONE|CONTRIBUTOR|FIRST_TIME_CONTRIBUTOR|FIRST_TIMER|MANNEQUIN)"/;
const NAMES_PEOPLE = new RegExp(
  String.raw`^(?:(?:${PERSON}|${ROLE})\s*==\s*'[^']+'|contains\(\s*fromJSON\(\s*'[^']*'\s*\)\s*,\s*(?:${PERSON}|${ROLE})\s*\))$`, "i");
const isPeopleCheck = (s) => NAMES_PEOPLE.test(s) && !OPEN_ROLES.test(s);

// Only conditions that must hold (joined by &&) can narrow who starts the job.
function readCondition(condition) {
  const expr = condition.replace(/^\s*\$\{\{([\s\S]*)\}\}\s*$/, "$1");
  let events = null;
  let checksPeople = false;
  for (const required of split(expr, "&&")) {
    const options = split(required, "||");
    if (options.every((o) => EVENT_IS.test(o))) events = options.map((o) => EVENT_IS.exec(o)[1]);
    if (options.every(isPeopleCheck)) checksPeople = true;
  }
  return { events, checksPeople };
}

// Does every agent in the job refuse people without write access?
function readGate(agentSteps) {
  const answers = agentSteps.map((s) => {
    const bypasses = GATE_BYPASS[s.action];
    if (!bypasses) return "open";
    const values = bypasses.map((k) => String(s.with[k] ?? "")).filter(Boolean);
    if (values.some((v) => v.split(",").some((x) => x.trim() === "*"))) return "open";
    return values.some((v) => v.includes("${{")) ? "unknown" : "closed";
  });
  return answers.includes("open") ? "open" : answers.includes("unknown") ? "unknown" : "closed";
}

function readStart(job, isPrivate) {
  const { events, checksPeople } = readCondition(job.condition);
  const triggers = events ? job.triggers.filter((t) => events.includes(t)) : job.triggers;
  const fromOutside = triggers.filter((t) => OUTSIDER_TRIGGERS.has(t));
  const readsIssues = !isPrivate && fromOutside.length === 0 && job.readsIssues;
  // The input is there only when a person or another workflow starts the job.
  const readsThread = !isPrivate && fromOutside.length === 0 && job.readsChosenThread &&
    triggers.some((t) => t === "workflow_dispatch" || t === "workflow_call");
  const outsideText = readsIssues || readsThread || (!isPrivate && fromOutside.length > 0);
  const shared = job.agentSteps.find((s) => s.reusable);
  if (shared) return { startedBy: STARTED_BY.unknown, outsideText, note: `calls ${shared.reusable}, which was not read, so who can start it is unknown` };

  const gate = readGate(job.agentSteps);
  let note = readsIssues ? "a script in the job reads issues, which outsiders can write"
    : readsThread ? "whoever starts it chooses a pull request or issue, which an outsider may have written" : null;
  const who = triggers.map((t) => {
    if (t === "schedule") return STARTED_BY.schedule;
    if (INSIDER_TRIGGERS.has(t)) return STARTED_BY.write;
    if (!OUTSIDER_TRIGGERS.has(t)) return STARTED_BY.unknown;
    if (gate === "closed") {
      note = "the action checks for write access";
      return STARTED_BY.write;
    }
    if (checksPeople) {
      note = "the workflow checks who started it";
      return STARTED_BY.check;
    }
    if (gate === "unknown") return STARTED_BY.unknown;
    return isPrivate ? STARTED_BY.repo : STARTED_BY.anyone;
  });
  return { startedBy: mostOpen(who), outsideText, note };
}

// ---- what it can reach, and how risky that is ----

const NOUN = {
  contents: "code", issues: "issues", "pull-requests": "pull requests", actions: "workflow runs", packages: "packages",
  discussions: "discussions", deployments: "deployments", checks: "checks", statuses: "commit statuses", pages: "pages",
  "security-events": "security alerts",
};

function readReach(job, repo) {
  const { permissions: p } = job;
  const reach = [];
  const credentials = job.secrets.filter((s) => s !== "GITHUB_TOKEN" && s !== "inherit");
  let powerful = false; // can change code, or holds a credential for something beyond the model
  let writes = false;
  let note = null;

  if (!p.declared) {
    reach.push(`use the default token permissions of ${repo} (not declared, so possibly write)`);
    powerful = writes = true;
  } else if (p.all) {
    reach.push(`${p.all === "write-all" ? "change" : "read"} everything in ${repo}`);
    if (p.all === "write-all") powerful = writes = true;
  }
  const cloudIdentity = p.all === "write-all" || p.scopes?.["id-token"] === "write";
  for (const [scope, level] of Object.entries(p.scopes ?? {})) {
    if (scope === "id-token" || level === "none") continue;
    const noun = NOUN[scope] ?? scope;
    reach.push(`${level === "read" ? "read" : scope === "contents" ? "change" : "edit"} ${noun} in ${repo}`);
    if (level === "write") writes = true;
    if (level === "write" && scope === "contents") powerful = true;
  }
  // The permission to request identity tokens may open any service that trusts this repository.
  // When an agent action uses it to log in to Claude and nothing else here uses it, that
  // explains why it is there, so it does not raise the risk. A cloud login is not treated the
  // same way: a cloud account can hold more than a model.
  const claudeLogin = p.all !== "write-all" && !job.cloudLogin &&
    job.agentSteps.some((s) => s.with?.anthropic_federation_rule_id);
  if (cloudIdentity) {
    reach.push("request identity tokens for outside services");
    if (claudeLogin) note = "its identity token is used to log in to Claude; whether other services accept it was not checked";
    else powerful = true;
  }
  // Without a github_token input, the Claude action trades its identity token for the Claude
  // GitHub App's token, whose permissions are not the ones in this file.
  if (cloudIdentity && job.agentSteps.some((s) => s.action === CLAUDE_ACTION && !s.with.github_token)) {
    reach.push(`act in ${repo} with the permissions of the Claude GitHub App`);
    credentials.push("Claude GitHub App token");
    powerful = writes = true;
  }
  if (job.secrets.includes("inherit")) {
    credentials.push(`every secret available to ${repo}`);
    reach.push(`use every secret available to ${repo}`);
    powerful = true;
  }
  for (const s of job.secrets) {
    if (s === "GITHUB_TOKEN" || s === "inherit" || job.modelKeys.includes(s)) continue;
    reach.push(`use ${s}`);
    powerful = true;
  }
  const hasToken = !p.declared || p.all || Object.values(p.scopes).some((v) => v !== "none");
  if (hasToken) credentials.push("GITHUB_TOKEN");
  return { credentials, reach, powerful, writes, note };
}

// One entry per job that runs an agent.
export function workflowAgents(scanned, { repo, isPrivate }) {
  return scanned.jobs.filter((j) => j.isAgent).map((job) => {
    const { startedBy, outsideText, note } = readStart(job, isPrivate);
    const { credentials, reach, powerful, writes, note: reachNote } = readReach(job, repo);
    return {
      job: job.id,
      risk: rateAgent({ startedBy, outsideText, powerful, writes }),
      started_by: startedBy,
      outside_text: outsideText,
      credentials,
      reach,
      why: [`runs ${job.signals.filter((s) => !/^(?:secret|installs):/.test(s)).map((s) => s.slice(s.indexOf(":") + 1)).join(", ")}${job.through.length ? ` through ${job.through.join(", ")}` : ""}`, ...[note, reachNote].filter(Boolean)],
      permissions_declared: job.permissions.declared,
    };
  });
}

export function workflowFlags(agents) {
  const flags = [];
  const jobs = (list) => list.map((a) => a.job).join(", ");
  const undeclared = agents.filter((a) => !a.permissions_declared);
  if (undeclared.length)
    flags.push({ type: "token_permissions_not_declared", detail: `job ${jobs(undeclared)} uses the repository's default token permissions` });
  const critical = agents.filter((a) => a.risk === "critical");
  if (critical.length)
    flags.push({ type: "untrusted_input_with_write", detail: `anyone can start job ${jobs(critical)}, and it can change code or use a secret` });
  const high = agents.filter((a) => a.risk === "high");
  if (high.length)
    flags.push({ type: "outside_text_with_write", detail: `outsiders' text can reach job ${jobs(high)}, and it can change code or use a secret` });
  return flags;
}
