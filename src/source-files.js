// Sources that people add themselves, one file each in <registry>/sources/: a list of agents
// (here) or a description of a service (source-api.js). A file holds facts, never code, a key or an address. Anything it says that is not understood is an
// error: skipping it would quietly give a wrong picture.

import { readdir, readFile, stat } from "node:fs/promises";
import { join, parse as parsePath } from "node:path";
import { parseDocument } from "yaml";
import { agentFromFacts, REACH_WORDS, START_WORDS } from "./engine/index.js";
import { collectApi, readApi } from "./source-api.js";
import { checker, isMap, plain, SourceFileError } from "./source-check.js";

const MAX_BYTES = 1_000_000;
const MAX_AGENTS = 5000;
const OLD_DAYS = 30;
const DAY_MS = 864e5;
// ON7S_INGEST_URL and ON7S_WEBHOOK_URL already mean something else.
const RESERVED = ["ingest", "webhook"];

/** The files in <registry>/sources/, by name. Reads no contents. */
export async function findSourceFiles(dir) {
  const folder = join(dir, "sources");
  let names;
  try {
    names = await readdir(folder);
  } catch (err) {
    if (err?.code === "ENOENT") return [];
    throw err;
  }
  return names
    .filter((n) => /\.(ya?ml|json)$/i.test(n) && !n.startsWith("."))
    .sort()
    .map((file) => ({ name: parsePath(file).name, file, path: join(folder, file) }));
}

/** Why a file's name can't be the name of a source, or null. */
export function nameProblem(source, all, builtIn) {
  if (!/^[a-z][a-z0-9_]{0,39}$/.test(source.name)) return `the file name must be lowercase letters, numbers and _, for example in_house.yaml`;
  if (RESERVED.includes(source.name)) return `${source.name} is used by On7s's own settings; give the file another name`;
  if (builtIn.includes(source.name)) return `${source.name} is a built-in source; give the file another name`;
  if (all.filter((s) => s.name === source.name).length > 1) return `more than one file is called ${source.name}`;
  return null;
}

const LIST_KEYS = ["type", "as_of", "empty", "agents"];
const AGENT_KEYS = ["id", "name", "active", "owner", "purpose", "started_by", "outside_text", "credentials", "reach", "last_active"];

function readAgent(raw, where, c) {
  if (!isMap(raw)) return c.bad(where, "must have fields such as id and name");
  c.keys(raw, AGENT_KEYS, where);
  const at = (k) => `${where}, ${k}`;
  // An empty field counts as left out. `reach: []` is different: it says "nothing".
  const given = (k, read) => (raw[k] === undefined || raw[k] === null ? undefined : read(raw[k], at(k)));

  const id = c.text(raw.id, at("id"), 100);
  if (id && !/^[A-Za-z0-9][\w.@/-]*$/.test(id)) c.bad(at("id"), "may only have letters, numbers and . _ - @ /");
  return {
    id,
    name: given("name", c.text),
    active: given("active", c.truth),
    owner: given("owner", c.text),
    purpose: given("purpose", (v, w) => c.text(v, w, 500)),
    started_by: given("started_by", (v, w) => c.word(v, Object.keys(START_WORDS), w)),
    outside_text: raw.outside_text === "unknown" ? undefined : given("outside_text", c.truth),
    credentials: given("credentials", (v, w) => c.list(v, w).map((x) => c.text(x, w))),
    reach: given("reach", (v, w) => c.list(v, w).map((r) => {
      if (!isMap(r)) return c.bad(w, "each entry needs `what` and `can`");
      c.keys(r, ["what", "can", "private"], w);
      return { what: c.text(r.what, `${w}, what`), can: r.can === undefined ? "unknown" : c.word(r.can, REACH_WORDS, `${w}, can`), private: r.private == null || r.private === "unknown" ? undefined : c.truth(r.private, `${w}, private`) };
    })),
    last_active: given("last_active", c.day),
  };
}

/** What a file says, before its meaning is checked. */
function parseFile(content) {
  const doc = parseDocument(content);
  // The parser's own message quotes the line, which may hold a secret.
  if (doc.errors.length)
    throw new SourceFileError(doc.errors.map((e) => `line ${e.linePos?.[0]?.line ?? "?"}: not valid YAML (${e.code.toLowerCase().replaceAll("_", " ")})`));
  let raw;
  try {
    raw = doc.toJS({ maxAliasCount: 20 });
  } catch {
    throw new SourceFileError(["it refers to itself too often"]);
  }
  if (!isMap(raw)) throw new SourceFileError(["it must start with `type: list` or `type: api`"]);
  if (raw.type !== "list" && raw.type !== "api") throw new SourceFileError(["type must be `list` or `api`"]);
  return raw;
}

/** Reads a `type: list` file. Throws a SourceFileError that says everything that is wrong. */
export function readListFile(content, { name, file, now }) {
  const raw = parseFile(content);
  if (raw.type !== "list") throw new SourceFileError(["type must be `list`"]);

  const c = checker();
  c.keys(raw, LIST_KEYS, "the file");
  const asOf = c.day(raw.as_of, "as_of");
  const age = asOf ? Math.floor((now.getTime() - Date.parse(asOf)) / DAY_MS) : 0;
  if (age < -1) c.bad("as_of", "is in the future");
  const mayBeEmpty = raw.empty === undefined ? false : c.truth(raw.empty, "empty");
  const items = c.list(raw.agents ?? null, "agents");
  if (items.length > MAX_AGENTS) throw new SourceFileError([`it has more than ${MAX_AGENTS} agents`]);

  const agents = items.map((a, n) => readAgent(a, `agent ${n + 1}${typeof a?.id === "string" ? ` (${plain(a.id).slice(0, 60)})` : ""}`, c));
  const seen = new Set();
  for (const a of agents) {
    if (a?.id && seen.has(a.id)) c.bad(a.id, "is listed twice");
    seen.add(a?.id);
  }
  if (c.problems.length) throw new SourceFileError(c.problems);

  return {
    source: name,
    mayBeEmpty,
    facts: agents,
    identities: agents.map((a) => agentFromFacts(name, a, `listed in ${file}`)).sort((a, b) => a.id.localeCompare(b.id)),
    removedWhy: () => `It is no longer listed in ${file}.`,
    context: {
      notes: [
        `whether ${file} is right and complete: people wrote it, and On7s can't check it`,
        ...(age > OLD_DAYS ? [`what changed since ${asOf}: ${file} is more than ${OLD_DAYS} days old`] : []),
      ],
    },
  };
}

export async function collectFile(source, { now, env, fetchImpl }) {
  if ((await stat(source.path)).size > MAX_BYTES) throw new SourceFileError(["it is larger than 1 MB"]);
  const content = await readFile(source.path, "utf8");
  const raw = parseFile(content);
  return raw.type === "api" ? collectApi(readApi(raw, source), { env, fetchImpl }) : readListFile(content, { ...source, now });
}
