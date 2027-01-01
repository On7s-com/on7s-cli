// Keeps credentials out of the registry. Config files and names are written by people,
// so a secret can turn up in any of them. When in doubt these functions drop text:
// losing a detail is cheaper than storing a secret. They are pattern-based, so they
// reduce the risk and cannot rule it out.
//
// Every function is stable: redacting already-redacted text returns the same text.

export const REDACTED = "[redacted]";

// Token formats that are recognizable anywhere in a string.
const KNOWN_TOKENS =
  /\b(?:sk-ant-[\w-]{8,}|sk-(?:proj|admin|svcacct)-[\w-]{8,}|sk-[A-Za-z0-9]{20,}|xox[a-z]-[\w-]{8,}|xapp-[\w-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_\w{8,}|glpat-[\w-]{8,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]{10,4000}\.[\w-]+\.[\w-]*)/g;

// Addresses that let whoever has them post a message.
const WEBHOOKS = /\b(hooks\.slack(?:-gov)?\.com\/(?:services|workflows|triggers)|discord(?:app)?\.com\/api\/webhooks|(?<![\w-])[\w-]{1,100}\.webhook\.office\.com)\/[\w/@.-]+/gi;

export const redactKnownTokens = (s) => s.replace(KNOWN_TOKENS, REDACTED).replace(WEBHOOKS, `$1/${REDACTED}`);

const SENSITIVE_FLAG =
  /^(?:-H|-u|-p|--header|--user|--password|--pass|--\S*(?:token|secret|key|auth|credential|password)\S*|bearer|basic)$/i;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const looksRandom = (part) =>
  UUID.test(part) || (/^[A-Za-z0-9_]{20,}$/.test(part) && /\d/.test(part) && /[A-Za-z]/.test(part));

// Drops the user, query and fragment of a URL; returns null when `s` is not one.
function redactUrl(s) {
  const m = /^((?:[a-z][a-z0-9+.-]*):\/\/)([^/?#]*)([^?#]*)/i.exec(s);
  if (!m) return null;
  const path = m[3].split("/").map((p) => (looksRandom(p) ? REDACTED : p)).join("/");
  return m[1] + m[2].slice(m[2].lastIndexOf("@") + 1) + path;
}

function redactWord(word) {
  const url = redactUrl(word);
  if (url !== null) return url;
  const eq = word.indexOf("=");
  if (eq >= 0) return `${word.slice(0, eq)}=${REDACTED}`;
  return word.split(/([/.:,@]+)/).map((p) => (looksRandom(p) ? REDACTED : p)).join("");
}

// Command-like text: quoted strings, assignments and values of sensitive flags are dropped.
export function redactCommand(text) {
  const words = redactKnownTokens(text).replace(/(["'`])[\s\S]*?(?:\1|$)/g, REDACTED).split(/(\s+)/);
  let dropNext = false;
  return words
    .map((w) => {
      if (!w.trim()) return w;
      const out = dropNext ? REDACTED : redactWord(w);
      dropNext = !dropNext && SENSITIVE_FLAG.test(w);
      return out;
    })
    .join("");
}

// A Claude permission rule: `Tool` or `Tool(argument)`.
export function redactRule(rule) {
  const m = /^([^(]*)\(([\s\S]*?)(\)?)$/.exec(String(rule));
  return m ? `${m[1]}(${redactCommand(m[2])}${m[3]}` : redactKnownTokens(String(rule));
}

// The package or URL an npx/uvx server runs. Values of unknown flags are skipped because
// they may be secrets; the result can then be null even though a package was given.
const BOOLEAN_FLAGS = new Set(["-y", "--yes", "-q", "--quiet", "--no-install", "--prefer-offline", "--offline"]);
const PACKAGE_FLAGS = new Set(["-p", "--package", "--from"]);
export function launchedPackage(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    if (!a.startsWith("-")) return redactCommand(a);
    if (PACKAGE_FLAGS.has(a)) return args[i + 1] === undefined ? null : redactCommand(String(args[i + 1]));
    if (!BOOLEAN_FLAGS.has(a) && !a.includes("=")) i++;
  }
  return null;
}

// Basename of the program a server runs, without arguments, env assignments or its path.
export function programName(command) {
  const s = String(command ?? "").trim();
  const path = /^[A-Za-z]:\\/.test(s) ? s : s.split(/\s+/)[0];
  const name = path.split(/[\\/]/).pop().split(/\s+/)[0];
  return !name || path.includes("=") ? "unknown" : redactCommand(name);
}

// Snapshots written before redaction existed may hold raw values. Cleaning them on read
// keeps the diff from copying an old secret into the append-only event log.
function redactGrant(g) {
  if (g.startsWith("allow:")) return `allow:${redactRule(g.slice(6))}`;
  const mcp = /^(mcp:.*\([^:()]*: )(.*)\)$/s.exec(g);
  return mcp ? `${redactKnownTokens(mcp[1])}${redactCommand(mcp[2])})` : g;
}

function mapStrings(value, fn) {
  if (typeof value === "string") return fn(value);
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, fn));
  if (value && typeof value === "object")
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mapStrings(v, fn)]));
  return value;
}

// Last line of defence, applied to everything a collector returns before it is stored.
export function redactSnapshot(snap) {
  const clean = mapStrings(snap, redactKnownTokens);
  return {
    ...clean,
    identities: clean.identities.map((i) =>
      i.grants ? { ...i, grants: [...new Set(i.grants.map(redactGrant))].sort() } : i),
  };
}
