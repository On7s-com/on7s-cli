// A source described by a `type: api` file: where a service lists its agents, and which field
// holds which fact. The file may be copied from anywhere, so it can't choose where the key is
// sent, ask for another key, or do anything but read. The service's answer isn't trusted either.

import { agentFromFacts, REACH_WORDS, redactKnownTokens, START_WORDS } from "./engine/index.js";
import { getText, HIDDEN_STEP, HttpError, newBudget, sameAddress } from "./http.js";
import { baseAddress, checker, idPart, isMap, plain, SourceFileError } from "./source-check.js";

const MB = 1_000_000;
// Reaching a limit is a failure, never a shorter list.
export const LIMITS = { pageBytes: 5 * MB, totalBytes: 20 * MB, pages: 100, agents: 5000, entries: 500, ms: 120_000 };

const TOP_KEYS = ["type", "key_header", "key_prefix", "list", "items", "next_page", "fields", "cannot_see", "empty"];
const FIELD_KEYS = ["id", "name", "active", "owner", "purpose", "started_by", "outside_text", "credentials", "reach", "last_active"];
const PATH = /^[\w$@-]+(\.[\w$@-]+)*$/;
const KEY_HEADER = /^(authorization|x-[a-z0-9-]+|([a-z0-9]+-)*(key|token)(-[a-z0-9]+)*)$/i;
const TRUTH = [true, false];
const STARTS = Object.keys(START_WORDS);

// Does a field look like it holds a secret itself, rather than the name of one?
const SECRET_WORDS = /^(secrets?|passwords?|passwd|pwd|passphrase|tokens?|authorization|cookies?|jwt|pem|dsn|[a-z]+(key|secret|token|password)s?)$/;
const SECRET_ENDINGS = /^(keys?|auth|signature|credentials?|creds|bearer|headers?|otp|passcodes?|hash)$/;
const SECRET_NAMES = /(^|_)(connection_?strings?|conn_?str|webhooks?(_ur[li]s?)?|(hook|connection|conn|database|db|sas|callback|signed|presigned|jdbc|redis|mongo|mongodb|postgres)_ur[li]s?)$/;
// `issue_key` is an id, `access_key` is a secret.
const SECRET_KEYS = /(^|_)(api|access|private|signing|secret|auth|encryption|client|ssh|master|session|bearer|service|shared|admin|root)_keys?(_|$)/;
// `secret_string` is the secret, `secret_name` is about it.
const SECRET_INSIDE = /(^|_)(secrets?|passwords?|passwd|passphrase|tokens?|credentials?|authorization|jwt|apikey)_/;
const ABOUT_IT = /_(name|id|ids|type|kind|label|title|description|status|state|count|limit|owner|email|by|at|date|created|updated|expires|expiry|scopes?|used|enabled|active|provider|names)$/;
const HOLDS_SECRETS = /(^|_)(secret|key|token|credential|password|header|env|environment|variable)s?$/;
const SETTINGS = /^(env|environment|environment_variables|env_vars|variables)$/;
const words = (name) => name.replace(/([a-z\d])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z\d]+/).filter(Boolean);
/** `isId`: ids are often called key. `inEntry`: in a list of credentials or tools, `value` alone is the secret. */
function holdsSecret(path, { isId, inEntry } = {}) {
  const names = path.split(".").filter((p) => !/^\d+$/.test(p)).map((p) => words(p).join("_"));
  const lastWord = (n) => n.split("_").at(-1) ?? "";
  const last = names.at(-1) ?? "";
  if (names.some((n) => SECRET_WORDS.test(lastWord(n)) || SECRET_NAMES.test(n))) return true;
  if ((SECRET_INSIDE.test(last) || SECRET_KEYS.test(last)) && !ABOUT_IT.test(last)) return true;
  if (inEntry && SETTINGS.test(last)) return true;
  if (/^values?$/.test(lastWord(last))) return names.length > 1 ? names.slice(0, -1).some((n) => HOLDS_SECRETS.test(n)) : Boolean(inEntry);
  if (isId && lastWord(last) === "key") return false;
  return SECRET_ENDINGS.test(lastWord(last));
}

// ---- The file ----

/** Checks a description. Throws a SourceFileError that says everything that is wrong. */
export function readApi(raw, { name, file }) {
  const c = checker();
  c.keys(raw, TOP_KEYS, "the file");

  const path = (v, where) => {
    const p = c.text(v, where);
    if (p && !PATH.test(p)) return c.bad(where, "must be a field name, such as title or created_by.email");
    return p;
  };
  // A field whose value ends up in reports.
  const from = (v, where, kind) => {
    const p = path(v, where);
    if (p && holdsSecret(p, kind)) return c.bad(where, "looks like the field of a key or password; use the field with its name");
    return p;
  };
  const map = (v, allowed, where) => {
    if (!isMap(v)) return c.bad(where, `must have fields such as ${allowed.slice(0, 2).join(" and ")}`), {};
    c.keys(v, allowed, where);
    return v;
  };
  // Only the words of On7s are kept from these, so any field will do. What a field that may
  // hold a secret says is never repeated, though.
  const chosenFrom = (v, where) => {
    const p = path(v, where);
    return { from: p, ...(p && holdsSecret(p) ? { hide: true } : {}) };
  };
  // `active: enabled`, or `active: { from: state, values: { on: true, off: false } }`.
  const choice = (v, words, where) => {
    if (!isMap(v)) return chosenFrom(v, where);
    map(v, ["from", "values"], where);
    const spec = chosenFrom(v.from, `${where}, from`);
    if (v.values === undefined) return spec;
    if (!isMap(v.values) || !Object.keys(v.values).length) return c.bad(`${where}, values`, "must say what each value means"), spec;
    for (const [k, meaning] of Object.entries(v.values))
      if (!words.includes(meaning) && meaning !== "unknown")
        c.bad(`${where}, values, ${redactKnownTokens(k).slice(0, 60)}`, `must be one of ${[...new Set([...words, "unknown"])].join(", ")}`);
    return { ...spec, values: v.values };
  };
  const given = (m, k, read, where) => (m[k] === undefined || m[k] === null ? undefined : read(m[k], `${where}, ${k}`));

  const keyHeader = c.text(raw.key_header, "key_header", 60);
  if (keyHeader && !KEY_HEADER.test(keyHeader)) c.bad("key_header", "must be the name of a header for keys, such as Authorization or X-API-Key");
  const keyPrefix = given(raw, "key_prefix", (v, w) => c.text(v, w, 20), "the file");
  if (keyPrefix && !/^[A-Za-z][A-Za-z-]*$/.test(keyPrefix)) c.bad("key_prefix", "must be one word, such as Bearer");

  const list = c.text(raw.list, "list");
  if (list && !/^\/(?!\/)[^\s\\#]*$/.test(list)) c.bad("list", "must be a path such as /v1/bots; the address is set where the scan runs");
  else if (list?.includes("%") && HIDDEN_STEP.test(list.split("?")[0])) c.bad("list", "must not have slashes or dots written as codes");

  let next;
  if (raw.next_page != null) {
    const n = map(raw.next_page, ["from", "as"], "next_page");
    next = { from: path(n.from, "next_page, from"), as: given(n, "as", (v, w) => c.text(v, w, 60), "next_page") };
    if (next.as && !/^[\w.[\]-]+$/.test(next.as)) c.bad("next_page, as", "must be the name of a parameter, such as cursor");
  }

  const f = map(raw.fields, FIELD_KEYS, "fields");
  const fields = {
    id: from(f.id, "fields, id", { isId: true }),
    ...Object.fromEntries(["name", "owner", "purpose", "last_active"].map((k) => [k, given(f, k, (v, w) => from(v, w), "fields")])),
    active: given(f, "active", (v, w) => choice(v, TRUTH, w), "fields"),
    outside_text: given(f, "outside_text", (v, w) => choice(v, TRUTH, w), "fields"),
    started_by: given(f, "started_by", (v, w) => choice(v, STARTS, w), "fields"),
    credentials: given(f, "credentials", (v, w) => {
      if (!isMap(v)) return { each: from(v, w, { inEntry: true }) };
      map(v, ["each", "name"], w);
      return { each: path(v.each, `${w}, each`), name: from(v.name, `${w}, name`, { inEntry: true }) };
    }, "fields"),
    reach: given(f, "reach", (v, w) => {
      const m = map(v, ["each", "what", "can", "private"], w);
      return {
        // Without `what`, the entries themselves are kept.
        each: m.what == null ? from(m.each, `${w}, each`, { inEntry: true }) : path(m.each, `${w}, each`),
        what: given(m, "what", (x, y) => from(x, y, { inEntry: true }), w),
        can: given(m, "can", (x, y) => choice(x, REACH_WORDS, y), w),
        private: given(m, "private", (x, y) => choice(x, TRUTH, y), w),
      };
    }, "fields"),
  };

  const cannotSee = c.list(raw.cannot_see ?? null, "cannot_see").map((x) => c.text(x, "cannot_see"));
  if (Array.isArray(raw.cannot_see) && !cannotSee.length) c.bad("cannot_see", "must name at least one thing this source can't show");
  const description = {
    name, file, keyHeader, keyPrefix, list, next, fields, cannotSee,
    items: given(raw, "items", path, "the file"),
    mayBeEmpty: raw.empty === undefined ? false : c.truth(raw.empty, "empty"),
  };
  if (c.problems.length) throw new SourceFileError(c.problems);
  return description;
}

// ---- The address and the key ----

function connection({ name, keyHeader, keyPrefix, list }, env) {
  const [urlName, keyName] = ["URL", "KEY"].map((x) => `ON7S_${name.toUpperCase()}_${x}`);
  const unset = [urlName, keyName].filter((n) => !env[n]?.trim());
  if (unset.length) throw new Error(`set ${unset.join(" and ")} where the scan runs`);

  const key = env[keyName].trim();
  if (!/^[\x21-\x7e]{8,}$/.test(key)) throw new Error(`${keyName} must be at least 8 characters, without spaces`);
  const base = baseAddress(env[urlName], urlName);
  const root = base.pathname.replace(/\/+$/, "");
  const start = new URL(`${base.origin}${root}${list}`);
  if (start.origin !== base.origin || !start.pathname.startsWith(`${root}/`)) throw new Error(`list leads outside ${urlName}`);
  return { start, root, key, headers: { accept: "application/json", [keyHeader]: keyPrefix ? `${keyPrefix} ${key}` : key } };
}

// A file could point at a page that repeats what it was sent. Then nothing from it is used.
function keyFinder(key) {
  const coded = encodeURIComponent(key);
  const forms = [
    key, JSON.stringify(key).slice(1, -1), coded, coded.replace(/%[\dA-F]{2}/g, (x) => x.toLowerCase()),
    Buffer.from(key).toString("base64").replace(/=+$/, ""), Buffer.from(key).toString("base64url"),
  ];
  return (text) => forms.some((f) => text.includes(f));
}

// Looks at the texts themselves: JSON can spell the same text in many ways. Done before
// anything is cut or changed, because a piece of a key is still a secret.
function anyText(value, test) {
  const todo = [value];
  while (todo.length) {
    const v = todo.pop();
    if (typeof v === "string" || typeof v === "number") {
      if (test(String(v))) return true;
    } else if (v !== null && typeof v === "object")
      for (const [k, x] of Object.entries(v)) {
        if (test(k)) return true;
        todo.push(x);
      }
  }
  return false;
}

// ---- The pages ----

function get(value, path) {
  if (value === null || typeof value !== "object") return undefined;
  if (Object.hasOwn(value, path)) return value[path]; // also a name with a dot in it, such as @odata.nextLink
  const dot = path.indexOf(".");
  return dot > 0 && Object.hasOwn(value, path.slice(0, dot)) ? get(value[path.slice(0, dot)], path.slice(dot + 1)) : undefined;
}

// Compared without case and punctuation: next_page_url, nextPageUrl, @odata.nextLink.
const MORE = /^((odata)?next(page|cursor|token|pagetoken|pagelink|pageur[li]|recordsurl|ur[li]|link|offset|marker|key|href|id)?|has(more|next|nextpage|morepages|moreitems|moreresults)|more|moreavailable|(is)?truncated|continuation(token)?|paginationtoken|(after|end)?cursor|lastevaluatedkey|continue|moreitemsincollection)$/;
const YES_OR_NO = /^(has\w+|more|moreavailable|moreitemsincollection|(is)?truncated)$/; // which of those say it in so many words
const LAST = /^(is)?last(page)?$/;
const DONE = /^(is)?(complete|done)$/;
const TOTAL = /^(odata)?(total|totalcount|totalitems|totalresults|totalrecords|counttotal|totalsize|totalelements|totalentries|totalrows|totalhits)$|^odatacount$/;
const PAGES = /^(totalpages|pagecount|numpages|pages|lastpage)$/;
// Where services put these. Elsewhere, such a name is about something else.
const GROUP = /^(meta|metadata|paging|pagination|pageinfo|page|links|cursors?|responsemetadata|results?|response|data|resultinfo|additionaldata|listmetadata|pages|pagemeta|pager|paginginfo|paginationinfo|searchmetadata)$/;
const numberIn = (v) => (typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v)) ? Number(v) : NaN);
const isOff = (v) => v === false || v === "false";
const isOn = (v) => v === true || v === "true";
const simple = (k) => k.toLowerCase().replace(/[^a-z\d]/g, "");

/**
 * What an answer says about whether it is the last one:
 *   more     there is more, in so many words
 *   filled   a next page or cursor is filled in, which some services also do on the last page
 *   end      there is no more, in so many words
 *   noNext   a next page is there but empty
 *   total    how many there are
 */
function readSigns(body, list, itemsPath, headers, pages) {
  const signs = { more: null, filled: null, end: false, noNext: false, total: NaN };
  const more = (why) => { signs.more ??= why; };
  const total = (n) => { if (!Number.isNaN(n)) signs.total = Math.max(n, signs.total || 0); };
  const around = new Set(); // what the list is in
  for (let [v, rest] = [body, itemsPath ?? ""]; isMap(v) && v !== list; ) {
    around.add(v);
    const step = Object.keys(v).find((k) => rest === k || rest.startsWith(`${k}.`));
    if (step === undefined) break;
    [v, rest] = [v[step], rest.slice(step.length + 1)];
  }
  const look = (part, depth, inside = "") => {
    for (const [k, v] of Object.entries(part)) {
      const name = simple(k);
      const said = `\`${plain(k)}\` in the answer says`;
      if (YES_OR_NO.test(name) && MORE.test(name)) {
        if (isOff(v)) signs.end = true;
        else if (v) more(`${said} there is more`);
      } else if (LAST.test(name) && isOn(v)) signs.end = true;
      else if ((LAST.test(name) || DONE.test(name)) && isOff(v)) more(`${said} this is not the last page`);
      else if (DONE.test(name) && isOn(v)) signs.noNext = true; // may also mean that the request went well
      else if (name === "nextoffset" && !Number.isNaN(numberIn(v))) signs.offset = numberIn(v);
      else if (MORE.test(name) && !(isMap(v) && GROUP.test(name))) {
        const empty = !v || v === "null" || isOff(v) || (typeof v === "object" && Object.values(v).every((x) => !x));
        if (empty) signs.noNext = true;
        else signs.filled ??= `${said} there is more`;
      } else if (typeof v === "string" && v && (name === "after" ? !["", "cursors"].includes(inside) : name === "offset" && Number.isNaN(numberIn(v)))) signs.filled ??= `${said} there is more`;
      else if (name === "remaining" && numberIn(v) > 0) more(`${said} there is more`);
      else if (TOTAL.test(name)) total(numberIn(v));
      else if (name === "count") signs.count = numberIn(v); // of this page, or of everything
      if (PAGES.test(name)) {
        if (numberIn(v) > pages) more(`the answer says there are ${numberIn(v)} pages, and only ${pages} were read`);
        else if (numberIn(v) === pages) signs.noNext = true;
      }
      if (v === list || v === null || typeof v !== "object" || depth >= 4) continue;
      if (Array.isArray(v)) {
        if (name === "links" && v.length < 50 && v.some((l) => isMap(l) && /^next$/i.test(String(l.rel ?? "")) && (l.href || l.url))) more("a link in the answer points to a next page");
      } else if (GROUP.test(name) || around.has(v)) look(v, depth + 1, name);
    }
  };
  // Some services always send the link, and say next to it whether anything is there.
  const links = [...(headers.get("link") ?? "").matchAll(/<[^>]*>([^<]*)/g)].map((m) => m[1]).filter((x) => /rel="?next\b/i.test(x));
  if (links.some((x) => !/results="?false/i.test(x))) more("a `Link` header points to a next page");
  else if (links.length) signs.noNext = true;
  for (const h of ["X-Next-Page", "X-Next-Cursor", "X-Next-Token", "X-Continuation-Token", "X-MS-ContinuationToken", "X-MS-Continuation"])
    if (headers.get(h)?.trim()) more(`an \`${h}\` header points to a next page`);
  if (numberIn(headers.get("x-total-pages")?.trim()) > pages) more("an `X-Total-Pages` header says there are more pages");
  for (const h of ["x-total-count", "x-total"]) total(numberIn(headers.get(h)?.trim()));
  total(numberIn(/\/(\d+)$/.exec(headers.get("content-range")?.trim() ?? "")?.[1]));
  if (isMap(body)) look(body, 0);
  return signs;
}

// Is the list complete? Throws when it isn't, and says so when nobody can tell.
function checkEnd(signs, { found, lastPage, url, hasNext }) {
  const incomplete = (why) => new Error(`the list is not complete: ${why}. ${hasNext ? "Check `next_page` in the file" : "Describe it with `next_page` in the file"}; if that can't express it, this service needs a connector`);
  const filled = signs.offset > 0 && !(signs.total <= found) ? "`next_offset` in the answer says there is more" : signs.filled;
  // "There is more: no" is clearer than a next page that is still filled in.
  if (signs.more || (filled && !signs.end)) throw incomplete(signs.more ?? filled);
  const total = signs.count > found && !(signs.total <= found) ? signs.count : signs.total;
  if (total > found) {
    if (!signs.end) throw incomplete(`the answer says there are ${total}, and only ${found} were found`);
    return [`why the service counts ${total} agents: it listed ${found}, and said that there are no more`];
  }
  if (signs.end || signs.noNext || signs.total === found) return [];
  const asked = [...url.searchParams].some(([k, v]) => /^(limit|perpage|pagesize|size|count|first|top|maxresults|max)$/.test(simple(k)) && Number(v) === lastPage);
  return lastPage > 0 && (asked || [10, 20, 25, 30, 50, 100, 200, 250, 500, 1000].includes(lastPage))
    ? [`whether there are more than ${found} agents: the last page was exactly full, and the answer doesn't say if it is the last`]
    : [];
}

async function readPages(d, { start, root, headers, hasKey }, { fetchImpl, limits }) {
  const budget = newBudget({ ms: limits.ms, bytes: limits.totalBytes });
  const items = [];
  const visited = new Set();
  let url = start;
  for (;;) {
    if (visited.has(url.href)) throw new Error("the next page is one that was already read");
    if (visited.size >= limits.pages) throw new Error(`it has more than ${limits.pages} pages`);
    visited.add(url.href);
    const n = visited.size;

    const { text, headers: sent } = await getText(url, headers, { fetchImpl, budget, quiet: true, within: root, maxBytes: limits.pageBytes });
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(`page ${n} is not JSON`);
    }
    // The text too: a long number changes when it is read.
    if (hasKey(text) || anyText(body, hasKey)) throw new Error("its answer repeats the key, so nothing from it was used; check `list` in the file");
    const found = d.items ? get(body, d.items) : body;
    if (!Array.isArray(found)) throw new Error(d.items ? `\`${d.items}\` is not a list on page ${n}` : `page ${n} is not a list; name the field that holds it with \`items\``);
    if (items.length + found.length > limits.agents) throw new Error(`it has more than ${limits.agents} agents`);
    for (const x of found) items.push(x);

    const next = d.next && get(body, d.next.from);
    const signs = readSigns(body, found, d.items, sent, n);
    const pastTheEnd = signs.offset >= signs.total && signs.total <= items.length && Number(next) === signs.offset;
    if (next === undefined || next === null || next === "" || next === false || (signs.end && !signs.more) || pastTheEnd)
      return { items, pages: n, notes: checkEnd(signs, { found: items.length, lastPage: found.length, url, hasNext: Boolean(d.next) }) };
    if ((typeof next !== "string" && typeof next !== "number") || String(next).length > 4000) throw new Error(`\`${d.next.from}\` is not a usable next page`);
    if (d.next.as) {
      url = new URL(start);
      url.searchParams.set(d.next.as, String(next));
    } else {
      let link;
      try {
        link = new URL(String(next), url);
      } catch {
        throw new Error(`\`${d.next.from}\` is not an address; if it is a cursor, name its parameter with \`as\``);
      }
      url = sameAddress(link, url, root);
    }
  }
}

// ---- From answers to facts ----

const NO_ANSWER = Symbol("no answer");

function factReader(d, limits) {
  const present = new Map(); // field of a fact → was it in any answer?
  const odd = new Map(); // what was not understood → number of times

  const look = (item, path, label) => {
    const v = get(item, path);
    const at = `${label}: \`${path}\``;
    present.set(at, present.get(at) || v !== undefined);
    return v === undefined || v === null ? NO_ANSWER : v;
  };
  const notUnderstood = (label, path, v, hide) => {
    const shown = hide ? "a value" : typeof v === "object" ? (Array.isArray(v) ? "a list" : "a group of fields") : `"${plain(v).slice(0, 40)}"`;
    const what = `what ${shown} in \`${path}\` means for ${label}`;
    odd.set(what, (odd.get(what) ?? 0) + 1);
    return undefined;
  };
  const text = (item, path, label) => {
    if (!path) return undefined;
    const v = look(item, path, label);
    if (v === NO_ANSWER) return undefined;
    if (typeof v !== "string" && typeof v !== "number") return notUnderstood(label, path, v);
    return plain(v) || undefined;
  };
  const choice = (item, spec, words, label) => {
    if (!spec) return undefined;
    const v = look(item, spec.from, label);
    if (v === NO_ANSWER) return undefined;
    const meaning = !spec.values ? v : typeof v !== "object" && Object.hasOwn(spec.values, String(v)) ? spec.values[String(v)] : NO_ANSWER;
    if (meaning === "unknown") return undefined;
    return words.includes(meaning) ? meaning : notUnderstood(label, spec.from, v, spec.hide);
  };
  const entries = (item, path, label) => {
    const v = look(item, path, label);
    if (v === NO_ANSWER) return undefined; // not known, unlike an empty list
    if (!Array.isArray(v)) return notUnderstood(label, path, v);
    if (v.length > limits.entries) throw new Error(`an agent has more than ${limits.entries} entries in \`${path}\``);
    return v;
  };
  // An entry without a name still counts: leaving it out would make the agent look safer.
  const nameOf = (entry, path, label, otherwise) =>
    (path ? text(entry, path, label) : typeof entry === "string" || typeof entry === "number" ? plain(entry) : notUnderstood(label, d.fields[label].each, entry)) || otherwise;

  const id = (item, n) => {
    const v = isMap(item) ? get(item, d.fields.id) : undefined;
    const ok = (typeof v === "string" && v.trim() && v.length <= 200 && v.isWellFormed()) || Number.isSafeInteger(v);
    // Skipping it would quietly shorten the list.
    if (!ok) throw new Error(`entry ${n + 1} has no usable id in \`${d.fields.id}\``);
    if (redactKnownTokens(String(v)) !== String(v)) throw new Error(`the id of entry ${n + 1} looks like a key`);
    return idPart(v);
  };

  const read = (item, n) => {
    const { fields: f } = d;
    const lastActive = text(item, f.last_active, "last_active");
    const day = /^\d{4}-\d\d-\d\d(?=$|[T ])/.exec(lastActive ?? "")?.[0];
    return {
      id: id(item, n),
      name: text(item, f.name, "name"),
      owner: text(item, f.owner, "owner"),
      purpose: text(item, f.purpose, "purpose"),
      active: choice(item, f.active, TRUTH, "active"),
      started_by: choice(item, f.started_by, STARTS, "started_by"),
      outside_text: choice(item, f.outside_text, TRUTH, "outside_text"),
      last_active: day && !Number.isNaN(Date.parse(day)) ? day : lastActive === undefined ? undefined : notUnderstood("last_active", f.last_active, lastActive),
      credentials: f.credentials && entries(item, f.credentials.each, "credentials")?.map((e) => nameOf(e, f.credentials.name, "credentials", "unnamed credential")),
      reach: f.reach && entries(item, f.reach.each, "reach")?.map((e) => ({
        what: nameOf(e, f.reach.what, "reach", "something unnamed"),
        can: choice(e, f.reach.can, REACH_WORDS, "can") ?? "unknown",
        private: choice(e, f.reach.private, TRUTH, "private"),
      })),
    };
  };

  const notes = () => {
    const strange = [...odd].sort(([a], [b]) => (a < b ? -1 : 1)).map(([what, n]) => `${what} (${n} ${n === 1 ? "time" : "times"})`);
    return [
      ...[...present].filter(([, seen]) => !seen).map(([at]) => `${at} was in none of the answers; check the name in ${d.file}`),
      ...strange.slice(0, 20),
      ...(strange.length > 20 ? [`${strange.length - 20} more values that ${d.file} doesn't explain`] : []),
    ];
  };
  return { read, notes };
}

/** Asks the service for its agents. `env` holds the address and the key. */
export async function collectApi(d, { env, fetchImpl, limits = {} }) {
  const max = { ...LIMITS, ...limits };
  const { start, root, key, headers } = connection(d, env);
  const hasKey = keyFinder(key);
  const address = `${start.origin}${start.pathname}`;
  try {
    const { items, pages, notes } = await readPages(d, { start, root, headers, hasKey }, { fetchImpl, limits: max });
    const reader = factReader(d, max);
    const facts = items.map(reader.read);
    const seen = new Set();
    for (const f of facts) {
      if (seen.has(f.id)) throw new Error(`two agents have the same id in \`${d.fields.id}\``);
      seen.add(f.id);
    }
    const result = {
      source: d.name,
      mayBeEmpty: d.mayBeEmpty,
      asked: { address, pages },
      facts,
      identities: facts.map((f) => agentFromFacts(d.name, f, `described by ${d.file}`)).sort((a, b) => (a.id < b.id ? -1 : 1)),
      removedWhy: () => "The service no longer lists it.",
      context: {
        notes: [
          `whether ${d.file} describes the service correctly: people wrote it, and On7s can't check it`,
          ...d.cannotSee.map((x) => `${x} (said by ${d.file})`),
          ...notes,
          ...reader.notes(),
        ],
      },
    };
    return result;
  } catch (err) {
    throw Object.assign(new Error(explain(err, hasKey, max)), { address, status: err.status });
  }
}

// Only messages written here are passed on: others may quote the key, the address or the answer.
function explain(err, hasKey, limits) {
  if (err?.name === "TimeoutError" || err?.name === "AbortError") return `it took longer than ${limits.ms / 1000} seconds`;
  const code = err?.cause?.code;
  const ours = err instanceof HttpError || (err?.constructor === Error && !err.cause);
  const message = ours ? err.message : `the service could not be reached${/^[A-Z_]+$/.test(code ?? "") ? ` (${code})` : ""}`;
  if (hasKey(message)) return "the service sent the key back in a redirect or link";
  return message + (err.status === 401 || err.status === 403 ? " (check that the key is right and may read this)" : "");
}
