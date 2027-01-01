// What is known about an agent or gateway that takes many requests to read, kept per request.
//
// Each part has a key such as `reach/latest/myRole/inline/main`, and says what that one answer
// showed. A part that could not be read is `unread`: it keeps what an earlier scan learned about
// the same part, and nothing else, and whatever it holds could be more by now. So a danger that
// was seen stays until someone can look again, a danger that was seen to be fixed goes, and
// something new that can't be read is unknown, never safe.
//
//   unread        could not be read this time
//   seen          when an unread part was last read; a part that was read has none
//   what          what that means for who can start it, in words
//   start, how    a way to start it, and the words for it
//   maybe         { start, how } for the ways this part held before, when only the login is known now.
//                 `keepPolicy` leaves what came from a policy, when that could not be read either
//   byPolicy      a version that AWS permissions let people start, so `start/policy` counts
//   version       which version `latest` is
//   front         a gateway target that is an agent, not a tool
//   credentials   names
//   reach         { "<can>|<sort>|<group>": [names] }, which is smaller than a list of entries
//   tool          a tool that a gateway offers

import { agentFromFacts } from "./facts.js";

const MOST_OPEN = ["anyone", "unknown", "company", "chosen_people", "schedule"];
export const mostOpen = (starts) => MOST_OPEN.find((s) => starts.includes(s));
const unique = (...lists) => [...new Set(lists.flatMap((l) => l ?? []))];

// ---- Reach, in a small form ----

const sortOf = (r) => (r.private ? "private" : r.secret ? "secret" : r.private === false ? "public" : "");
const SORTS = { private: { private: true }, secret: { secret: true }, public: { private: false } };

export function packReach(reach) {
  const packed = new Map();
  for (const r of reach) {
    const key = `${r.can}|${sortOf(r)}|${r.group ?? ""}`;
    packed.set(key, unique(packed.get(key), [r.what]));
  }
  return Object.fromEntries(packed);
}

function unpackReach(all) {
  const found = new Map();
  for (const packed of all)
    for (const [key, names] of Object.entries(packed)) {
      const [can, sort, ...rest] = key.split("|");
      const group = rest.join("|");
      for (const what of names) found.set(`${key}|${what.toLowerCase()}`, { ...(group ? { group } : {}), what, can, ...(Object.hasOwn(SORTS, sort) ? SORTS[sort] : {}) });
    }
  // What every agent has comes first, and what is unknown last.
  const place = (r) => `${r.group ? 1 : r.can === "unknown" ? 2 : 0} ${r.group ?? ""} ${r.can} ${r.what}`;
  return [...found.values()].sort((a, b) => (place(a) < place(b) ? -1 : 1));
}

// ---- Two scans together ----

/** Two answers about the same part: everything either of them showed. */
export function joinParts(a, b) {
  const reach = new Map(Object.entries(a.reach ?? {}));
  for (const [k, names] of Object.entries(b.reach ?? {})) reach.set(k, unique(reach.get(k), names));
  const start = mostOpen([a.start, b.start]);
  const credentials = unique(a.credentials, b.credentials);
  return {
    ...a, ...b,
    ...(start ? { start, how: unique(a.how, b.how) } : {}),
    ...(credentials.length ? { credentials } : {}),
    ...(reach.size ? { reach: Object.fromEntries(reach) } : {}),
  };
}

const has = (parts, key) => Object.hasOwn(parts, key);
function closest(parts, key) {
  while (key && !has(parts, key)) key = key.slice(0, Math.max(0, key.lastIndexOf("/")));
  return key ? parts[key] : undefined;
}
// When was this last looked at? A part that isn't there was seen not to be there when the one above it was read.
const lastRead = (part, at) => (part ? part.seen ?? (part.unread ? undefined : at) : undefined);

const withMaybe = (key, old, maybe) =>
  (!maybe || !old?.start || (maybe.keepPolicy && key.endsWith("/policy")) ? old : { ...old, start: maybe.start, how: maybe.how });

// The latest version becomes an older one when a new one is made, and may then still be in use.
function moveLatest(before, now) {
  const moved = new Map(Object.entries(before));
  for (const root of ["start", "reach"]) {
    const [latest, older] = [`${root}/latest`, `${root}/versions`];
    const version = before[latest]?.version;
    if (!version || now[latest]?.version === version) continue;
    // When nobody could ever see which versions are in use, every fix would seem to change nothing.
    const mayBeInUse = now[`${older}/${version}`]?.unread || (now[older]?.unread && lastRead(before[older], "read"));
    if (!mayBeInUse) continue;
    for (const [key, part] of Object.entries(before))
      if (key === latest || key.startsWith(`${latest}/`)) moved.set(`${older}/${version}${key.slice(latest.length)}`, part);
  }
  return Object.fromEntries(moved);
}

/**
 * The parts of now, where those that could not be read keep what was known of them. Both sides
 * can hold older facts, because the web app and a scanner each have their own: the newest count.
 * `beforeAt` is when the scan of before was made.
 */
export function mergeParts(earlier, now, beforeAt) {
  const before = moveLatest(earlier, now);
  const merged = new Map(Object.entries(now));
  for (const key of new Set([...Object.keys(now), ...Object.keys(before)])) {
    const tried = closest(now, key);
    if (!tried?.unread) continue;
    const [own, old] = [has(now, key) ? now[key] : null, has(before, key) ? withMaybe(key, before[key], tried.maybe) : null];
    const [then, since] = [lastRead(closest(before, key), beforeAt), tried.seen];
    const [oldIsNewer, newIsNewer] = [then && since && then > since, then && since && since > then];
    if (!own && newIsNewer) continue; // gone since then
    const seen = [then, since].filter(Boolean).sort().at(-1);
    const { start: _s, how: _h, credentials: _c, reach: _r, tool: _t, ...bare } = own ?? { ...(tried.maybe ? { maybe: tried.maybe } : {}) };
    const facts = newIsNewer || !old ? (oldIsNewer ? bare : own) : oldIsNewer || !own ? { ...old, ...bare } : joinParts(old, own);
    merged.set(key, { ...facts, unread: true, ...(seen ? { seen } : {}) });
  }
  return Object.fromEntries(merged);
}

// ---- From parts to what is shown ----

const under = (parts, top) => Object.entries(parts).filter(([k]) => k === top || k.startsWith(`${top}/`)).map(([, p]) => p);

function startFrom(parts) {
  const start = mostOpen(parts.flatMap((p) => [p.start, p.unread ? "unknown" : undefined])) ?? "unknown";
  return { start, how: unique(...parts.map((p) => p.how), parts.filter((p) => p.unread && p.what).map((p) => p.what)).sort() };
}

/** `about`: a few words on what it is, such as "AgentCore agent in eu-west-1". */
export function agentFromParts(source, { id, name, active, about, more = {} }, parts) {
  // A policy decides nothing for an agent with a login of its own.
  const ways = Object.entries(parts).filter(([k]) => k === "start" || k.startsWith("start/"));
  const byPolicy = ways.some(([, p]) => p.byPolicy);
  const { start, how } = startFrom(ways.filter(([k]) => k !== "start/policy" || byPolicy).map(([, p]) => p));
  const reach = under(parts, "reach");
  const credentials = unique(...reach.map((p) => p.credentials));
  const agent = agentFromFacts(source, {
    id, name, active,
    started_by: start,
    outside_text: start === "anyone" ? true : undefined,
    credentials: [...credentials.filter((c) => c.startsWith("role ")).sort(), ...credentials.filter((c) => !c.startsWith("role ")).sort()],
    reach: [...unpackReach(reach.map((p) => p.reach ?? {})), ...(reach.some((p) => p.unread) ? [{ what: "what could not be read of its roles", can: "unknown" }] : [])],
    how,
  }, `${about}, started by ${how.join("; ")}`);
  return { ...agent, details: { ...agent.details, ...more, about, parts } };
}

export function gatewayFromParts(source, { id, name, active, more = {} }, parts) {
  const logins = under(parts, "login");
  const { start, how } = startFrom(logins);
  const offered = under(parts, "tools");
  const tools = unique(offered.map((p) => p.tool).filter(Boolean)).sort();
  const hidden = offered.some((p) => p.unread && !p.front);
  const names = [...tools, ...(hidden ? ["tools that could not be read"] : [])];
  const open = unique(...logins.filter((p) => p.start === "anyone").map((p) => p.how)).map((h) => (h === "no login" ? "it needs no login" : h));
  return {
    id: `${source}:gateway:${id}`, source, kind: "tool_gateway", name,
    status: active ? "active" : "inactive", created_at: null, created_by: null,
    grants: tools.map((t) => `tool:${t}`),
    flags: start === "anyone" && names.length ? [{ type: "tools_open_to_anyone", detail: `${open.join(" and ")}, and it gives access to ${names.join(", ")}` }] : [],
    details: {
      ...more,
      login: how.join("; "),
      unknown: [...(start === "unknown" ? ["who can use it"] : []), ...(hidden ? ["all the tools it gives"] : [])],
      parts,
    },
  };
}

/** An identity of this scan, with what was known before of the parts that could not be read. */
export function keepUnread(prev, now, beforeAt) {
  const [before, parts] = [prev?.details?.parts, now.details?.parts];
  if (!before || !parts || prev.kind !== now.kind || !Object.values(parts).some((p) => p.unread)) return now;
  const { region, about } = now.details;
  const base = { name: now.name, active: now.status === "active", about, more: { ...(region ? { region } : {}) } };
  const build = now.kind === "agent" ? [agentFromParts, `${now.source}:agent:`] : [gatewayFromParts, `${now.source}:gateway:`];
  return { ...now, ...build[0](now.source, { ...base, id: now.id.slice(build[1].length) }, mergeParts(before, parts, beforeAt)) };
}
