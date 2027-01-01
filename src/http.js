// Minimal JSON GET with retries. No dependencies on purpose.

import { setTimeout as sleep } from "node:timers/promises";

export const LOCAL = ["localhost", "127.0.0.1", "[::1]"];

export class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

// The headers hold a key, and fetch would pass one such as x-api-key on to wherever a service
// redirects. So a redirect or a next page is followed only at the address the key is for.
// `within` is the path the key is for, on a host that may serve others too.
export function sameAddress(location, url, within = "") {
  const [next, from] = [new URL(location, url), new URL(url)];
  if (next.origin !== from.origin)
    throw new HttpError(`GET ${from.pathname} refused: it leads to another address, ${next.origin}`);
  if (within && (!next.pathname.startsWith(`${within}/`) || HIDDEN_STEP.test(next.pathname)))
    throw new HttpError(`GET ${from.pathname} refused: it leads outside ${within}`);
  return next;
}

// A step to another folder (..) with its slashes or dots written as codes: some servers follow it.
// A coded slash inside a name is fine.
export const HIDDEN_STEP = /(^|\/|%(25)*2f|%(25)*5c)(\.|%(25)*2e){1,2}(\/|%(25)*2f|%(25)*5c|$)/i;

// fetch repeats a header it can't send in its error, and that is where the key is.
export function checkHeaders(headers) {
  for (const [name, value] of Object.entries(headers))
    if (!/^[\t\x20-\x7e\x80-\xff]*$/.test(String(value).trim()))
      throw new HttpError(`the value for ${name} has a line break or another character that can't be sent; set the key again, on one line`);
}

// Its own words can hold the address or a header.
function noConnection(err, what) {
  if (err?.name === "TimeoutError" || err?.name === "AbortError") return err;
  const code = /^[A-Z][A-Z0-9_]+$/.exec(err?.cause?.code ?? "")?.[0];
  return new HttpError(`${what} failed: could not connect${code ? ` (${code})` : ""}`);
}

/**
 * Sends something to an address the user set, and only there. `what` names the address in errors:
 * a webhook address is a secret itself, and someone may have put a password in another one.
 */
export async function post(address, headers, body, { fetchImpl = fetch, what }) {
  let url;
  try {
    url = new URL(String(address).trim());
  } catch {
    throw new HttpError(`${what} must be an address such as https://service.example.com/path`);
  }
  // Unprotected only on this computer: what is sent there can hold a token.
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOCAL.includes(url.hostname))) throw new HttpError(`${what} must start with https://`);
  if (url.username || url.password) throw new HttpError(`${what} must not have a user name or password in it`);
  checkHeaders(headers);
  let res;
  try {
    res = await fetchImpl(url.href, { method: "POST", headers, body, redirect: "manual" });
  } catch (err) {
    throw noConnection(err, `sending to ${what}`);
  }
  if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400))
    throw new HttpError(`sending to ${what} failed: it leads to another address; set that one if it is right`, res.status);
  return res;
}

/** What one source may use in all: time, and bytes read. */
export const newBudget = ({ ms, bytes }) => ({ signal: AbortSignal.timeout(ms), left: bytes });

// A provider that says "slow down" in its own way, with a 400.
const SLOW_DOWN = /<Code>(Throttling|ThrottlingException|RequestLimitExceeded)<\/Code>/;

// `method` is only ever GET, or POST for the few lists AWS puts behind one.
// `quiet` keeps the service's answer out of error messages. `signal` limits the total time.
async function request(start, headers, { retries = 4, fetchImpl = fetch, signal, quiet = false, method = "GET", within } = {}) {
  checkHeaders(headers);
  let url = start;
  let redirects = 0;
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await fetchImpl(url, { method, headers, redirect: "manual", signal });
    } catch (err) {
      throw noConnection(err, `${method} ${new URL(url).pathname}`);
    }
    if (res.ok) return res;

    const location = res.status >= 300 && res.status < 400 && res.headers.get("location");
    if (location) {
      url = sameAddress(location, url, within);
      if (++redirects > 5) throw new HttpError(`${method} ${new URL(start).pathname} failed: too many redirects`, res.status);
      attempt--;
      continue;
    }

    // 429, 5xx, and GitHub's rate-limit 403s (which carry retry-after or a zero remaining count) are worth retrying.
    const rateLimited403 =
      res.status === 403 && (res.headers.get("retry-after") || res.headers.get("x-ratelimit-remaining") === "0");
    const said = res.status === 400 ? (await res.text().catch(() => "")).slice(0, 5000) : null;
    const retriable = res.status === 429 || res.status >= 500 || rateLimited403 || SLOW_DOWN.test(said ?? "");
    if (!retriable || attempt >= retries) {
      const body = quiet ? "" : said ?? (await res.text().catch(() => ""));
      // Never echo request headers: they hold the key.
      throw new HttpError(`${method} ${new URL(url).pathname} failed: ${`${res.status} ${body.slice(0, 300)}`.trim()}`, res.status);
    }
    const retryAfter = Number(res.headers.get("retry-after"));
    await sleep(Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 60) * 1000 : 500 * 2 ** attempt, undefined, { signal });
  }
}

export async function getJson(url, headers, opts) {
  return (await request(url, headers, opts)).json();
}

/** The text of an answer of at most `maxBytes`, and its headers. `budget` limits all requests together. */
export async function getText(url, headers, { maxBytes, budget, ...opts }) {
  const res = await request(url, headers, { ...opts, signal: budget?.signal ?? opts.signal });
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body ?? []) {
    size += chunk.length;
    // Leaving the loop also stops the download.
    if (size > maxBytes) throw new HttpError(`GET ${new URL(url).pathname} failed: the answer is too large`);
    if (budget && (budget.left -= chunk.length) < 0) throw new HttpError("its answers are too large together");
    chunks.push(chunk);
  }
  return { text: Buffer.concat(chunks).toString("utf8"), size, headers: res.headers };
}

// Follows Link: <...>; rel="next" until there is none. `pick` extracts the items from each page.
export async function getAllLinked(url, headers, opts, pick = (body) => body) {
  const items = [];
  let next = url;
  while (next) {
    const res = await request(next, headers, opts);
    items.push(...pick(await res.json()));
    const m = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get("link") ?? "");
    next = m ? sameAddress(m[1], url) : null;
  }
  return items;
}
