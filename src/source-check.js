// Strict checks for the files in <registry>/sources/. Every problem is collected, so that a
// file can be corrected in one go.

import { redactKnownTokens } from "./engine/index.js";
import { LOCAL } from "./http.js";

export const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** Everything wrong with a file, so that it can be corrected in one go. */
export class SourceFileError extends Error {
  constructor(problems) {
    const shown = problems.slice(0, 20);
    super([...shown, ...(problems.length > shown.length ? [`and ${problems.length - shown.length} more problems`] : [])].join("\n"));
    this.problems = problems;
  }
}

// Collects problems instead of stopping at the first one. Values are never repeated in them
// when they could be a secret.
export function checker() {
  const problems = [];
  const bad = (where, what) => { problems.push(`${where}: ${what}`); };
  const keys = (map, allowed, where) => {
    for (const k of Object.keys(map))
      if (k === "risk") bad(where, "leave risk out; On7s works it out from the facts");
      else if (!allowed.includes(k)) bad(where, `"${plain(k).slice(0, 60)}" is not a known field; use ${allowed.join(", ")}`);
  };
  const text = (v, where, max = 300) => {
    if (typeof v !== "string" || !v.trim()) return bad(where, "must be text");
    if (v.length > max) return bad(where, `must be at most ${max} characters`);
    if (/[\u0000-\u001f\u007f]/.test(v.trim())) return bad(where, "must be one line of plain text");
    if (redactKnownTokens(v) !== v) return bad(where, "looks like a key or password; write its name instead, and replace that key");
    return v.trim();
  };
  const truth = (v, where) => (typeof v === "boolean" ? v : bad(where, "must be true or false"));
  const word = (v, allowed, where) => (allowed.includes(v) ? v : bad(where, `must be one of ${allowed.join(", ")}`));
  const day = (v, where) => {
    const ok = typeof v === "string" && /^\d{4}-\d\d-\d\d$/.test(v) && !Number.isNaN(Date.parse(v)) && new Date(v).toISOString().startsWith(v);
    return ok ? v : bad(where, "must be a date such as 2027-01-01");
  };
  const list = (v, where) => (Array.isArray(v) ? v : (bad(where, "must be a list"), []));
  return { problems, bad, keys, text, truth, word, day, list };
}

/** Text from outside, made safe to store and show: one line, no known key formats, not too long.
 * It is cut before it is searched, so that a huge name can't keep a scan busy. */
export const plain = (v) =>
  redactKnownTokens(String(v).slice(0, 4000)).toWellFormed().replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim().slice(0, 300).toWellFormed();

/** A provider's id as part of ours. Different ids stay different. */
export const idPart = (v) => String(v).trim().replace(/[^\w.@/-]/gu, encodeURIComponent);

/** The address a key is sent to. It isn't repeated in errors: someone may have put a password in it. */
export function baseAddress(value, setting) {
  let base;
  try {
    base = new URL(value.trim());
  } catch {
    throw new Error(`${setting} must be an address such as https://service.example.com`);
  }
  if (base.protocol !== "https:" && !(base.protocol === "http:" && LOCAL.includes(base.hostname)))
    throw new Error(`${setting} must start with https://`);
  if (base.username || base.password || base.search || base.hash) throw new Error(`${setting} must be only an address, without a user name, ? or #`);
  return base;
}
