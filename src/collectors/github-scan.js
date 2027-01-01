// Pure functions that read the agent configuration checked into a repository.
// Workflows are read in workflow.js.

import { launchedPackage, programName, redactKnownTokens, redactRule } from "../engine/redact.js";

// Files that configure coding agents in a repository.
export const CONFIG_PATTERNS = [
  /^CLAUDE\.md$/, /(^|\/)CLAUDE\.md$/,
  /^AGENTS\.md$/, /(^|\/)AGENTS\.md$/,
  /^GEMINI\.md$/,
  /^\.github\/copilot-instructions\.md$/,
  /^\.github\/instructions\/.+\.instructions\.md$/,
  /^\.cursorrules$/, /^\.cursor\/rules\/.+/,
  /^\.claude\/settings\.json$/,
  /^\.claude\/(agents|commands|skills)\/.+/,
  /^\.mcp\.json$/, /^\.cursor\/mcp\.json$/, /^\.vscode\/mcp\.json$/,
];
export const isConfigFile = (path) => CONFIG_PATTERNS.some((re) => re.test(path));
export const isMcpFile = (path) => /^(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json)$/.test(path);

// MCP servers from .mcp.json / .cursor/mcp.json (mcpServers) or .vscode/mcp.json (servers).
// Keeps only the name and where it points; args and env are dropped because they can hold secrets.
export function scanMcpConfig(text) {
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    return { error: "not valid JSON", servers: [] };
  }
  const servers = json.mcpServers ?? json.servers ?? {};
  return {
    servers: Object.entries(servers)
      .map(([rawName, s]) => {
        const name = redactKnownTokens(rawName);
        if (s?.url) {
          let host = "unknown";
          try { host = new URL(s.url).host; } catch {}
          return { name, transport: s.type ?? "http", target: host };
        }
        const command = programName(s?.command);
        const pkg = command === "npx" || command === "uvx" ? launchedPackage(s.args ?? []) : null;
        return { name, transport: "stdio", target: pkg ? `${command} ${pkg}` : command };
      })
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
}

// Permission rules from .claude/settings.json (permissions.allow / ask / deny).
export function scanClaudeSettings(text) {
  try {
    const p = JSON.parse(text).permissions ?? {};
    return { allow: (p.allow ?? []).map(redactRule).sort(), deny: (p.deny ?? []).map(redactRule).sort(), defaultMode: p.defaultMode ?? null };
  } catch {
    return { error: "not valid JSON", allow: [], deny: [], defaultMode: null };
  }
}

// ---- AI SDKs used by code in a repository -------------------------------------------
// Only manifests are read, and only dependencies that ship with the code (not dev tools),
// so a mention in docs or tests never counts: detect use, not mention.

// Frameworks where a model chooses actions and calls tools.
const AGENT_SDKS = new Set([
  "langgraph", "@langchain/langgraph", "crewai", "@openai/agents", "openai-agents", "@anthropic-ai/claude-agent-sdk",
  "claude-agent-sdk", "pydantic-ai", "pydantic-ai-slim", "autogen", "pyautogen", "autogen-agentchat", "@autogenai/autogen",
  "smolagents", "mastra", "@mastra/core", "llama-index-agent-openai",
]);
// Raw model SDKs: they call a model, but do not show that an agent acts on the result.
const MODEL_SDKS = new Set([
  "openai", "@anthropic-ai/sdk", "anthropic", "@google/genai", "@google/generative-ai", "google-genai",
  "google-generativeai", "ai", "@ai-sdk/openai", "@ai-sdk/anthropic", "@langchain/core", "langchain", "langchain-core",
  "langchain-openai", "langchain-anthropic", "litellm", "cohere", "mistralai", "@mistralai/mistralai", "groq",
  // MCP libraries build or call tool servers. A server is a tool for agents, not an agent: real
  // repositories use them for plugins, scripts and test servers, which made this too noisy.
  "@modelcontextprotocol/sdk", "mcp", "fastmcp",
]);

// Examples, demos, tests and docs show how to use a library; they are not what the company runs.
const NOT_SHIPPED = /(^|\/)(node_modules|vendor|third_party|\.venv|venv|dist|build|examples?|demos?|samples?|tests?|__tests__|fixtures|docs?|tutorials?|cookbooks?)\//i;

export const isManifestFile = (path) =>
  !NOT_SHIPPED.test(path) &&
  /(^|\/)(package\.json|pyproject\.toml|requirements[^/]*\.txt)$/.test(path);

export const isCodeownersFile = (path) => /^(\.github\/|docs\/)?CODEOWNERS$/.test(path);

const sdkClass = (name) => (AGENT_SDKS.has(name) ? "agent" : MODEL_SDKS.has(name) ? "model" : null);
const pyName = (s) => String(s).trim().toLowerCase().replace(/[_.]+/g, "-");

// The AI SDKs a manifest depends on: [{ sdk, class: "agent" | "model" }], sorted, no duplicates.
export function scanManifest(path, text) {
  const names = [];
  const file = path.split("/").pop();
  if (file === "package.json") {
    try {
      const j = JSON.parse(text);
      for (const k of ["dependencies", "optionalDependencies", "peerDependencies"]) names.push(...Object.keys(j[k] ?? {}));
    } catch {
      return { error: "not valid JSON", sdks: [] };
    }
  } else if (file === "pyproject.toml") {
    // [project] dependencies = ["name>=1", ...] and [tool.poetry.dependencies] name = "..."
    const deps = /^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(text);
    for (const m of (deps?.[1] ?? "").matchAll(/["']\s*([A-Za-z0-9_.-]+)/g)) names.push(pyName(m[1]));
    const poetry = /^\[tool\.poetry\.dependencies\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(text);
    for (const m of (poetry?.[1] ?? "").matchAll(/^\s*([A-Za-z0-9_.-]+)\s*=/gm)) names.push(pyName(m[1]));
  } else {
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*([A-Za-z0-9_.-]+)\s*(\[[^\]]*\])?\s*([<>=!~;@#]|$)/.exec(line);
      if (m && !line.trim().startsWith("#") && !line.trim().startsWith("-")) names.push(pyName(m[1]));
    }
  }
  const found = new Map();
  for (const n of names) {
    const c = sdkClass(n);
    if (c) found.set(n, c);
  }
  return { sdks: [...found].map(([sdk, cls]) => ({ sdk, class: cls })).sort((a, b) => a.sdk.localeCompare(b.sdk)) };
}

// Who the repository says should answer for it: handles and team names from CODEOWNERS.
// The owners of the catch-all rule come first; otherwise everyone named, at most 5.
export function parseCodeowners(text) {
  const rules = text.split(/\r?\n/)
    .map((l) => l.replace(/#.*/, "").trim().split(/\s+/))
    .filter((p) => p.length > 1)
    .map(([pattern, ...owners]) => ({ pattern, owners: owners.filter((o) => /^@[\w.-]+(\/[\w.-]+)?$/.test(o) || /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(o)) }));
  const catchAll = rules.filter((r) => r.pattern === "*").flatMap((r) => r.owners);
  const all = catchAll.length ? catchAll : rules.flatMap((r) => r.owners);
  return [...new Set(all)].slice(0, 5);
}

// Fallback when a repository has no CODEOWNERS: the people who made most of its recent commits.
// `commits` is GitHub's list of recent commits. Bots are left out, and so are people with
// no GitHub account (their commits have no login). Public GitHub handles only, never emails.
export function topCommitters(commits, max = 2) {
  const counts = new Map();
  for (const c of Array.isArray(commits) ? commits : []) {
    const login = c?.author?.login;
    if (!login || c.author.type === "Bot" || /\[bot\]$/i.test(login)) continue;
    counts.set(login, (counts.get(login) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, max).map(([l]) => `@${l}`);
}
