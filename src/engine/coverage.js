// "Could not see it" must never be recorded as "it is gone".
//
// A collector may return `coverage` next to its identities. It is plain data, so a scan can
// be uploaded with it. It is used during the scan and is not written to the snapshot:
//   unseen           id prefixes the token could not read this time
//   app_scopes       "unknown" when Slack did not say which permissions apps have
//
// An identity that was not read at all this time has `seen_at`: when it was last read, or null
// for never. The web app and a scanner each keep their own last known state; the newest counts.
//
// An identity that was read only in part says so itself, in `details.parts`; see parts.js.

import { keepUnread } from "./parts.js";

export const isUnseen = (coverage, id) => (coverage?.unseen ?? []).some((prefix) => id.startsWith(prefix));

// A Slack bot whose app permissions could not be read keeps what an earlier scan learned
// about the same app: they are unknown, not gone.
function keepAppScopes(prev, curr) {
  const known = prev.details?.is_internal !== undefined && prev.details.api_app_id === curr.details?.api_app_id;
  if (!known || curr.details?.is_internal !== undefined) return curr;
  return {
    ...curr,
    grants: prev.grants,
    flags: [...(curr.flags ?? []), ...(prev.flags ?? []).filter((f) => f.type === "slack_broad_scopes")],
    details: { ...curr.details, is_internal: prev.details.is_internal },
  };
}

export function applyCoverage(previous, snap, previousAt) {
  const { coverage, removedWhy: _, ...stored } = snap;
  if (!coverage) return stored;

  const before = new Map(previous.map((i) => [i.id, i]));
  const present = new Set(stored.identities.map((i) => i.id));
  const lastSeen = (i) => (i.seen_at === undefined ? previousAt : i.seen_at);
  const keep = (i) => (lastSeen(i) === undefined ? i : { ...i, seen_at: lastSeen(i) });
  const kept = previous.filter((i) => !present.has(i.id) && isUnseen(coverage, i.id)).map(keep);

  const identities = stored.identities.map((i) => {
    const prev = before.get(i.id);
    if (!prev) return i;
    if (i.seen_at !== undefined && isUnseen(coverage, i.id)) return !i.seen_at || lastSeen(prev) > i.seen_at ? keep(prev) : i;
    return coverage.app_scopes === "unknown" ? keepAppScopes(prev, i) : keepUnread(prev, i, previousAt);
  });
  identities.push(...kept);
  identities.sort((a, b) => a.id.localeCompare(b.id));

  const notes = [...(stored.context?.notes ?? [])];
  if (kept.length)
    notes.push(`${kept.length} ${kept.length === 1 ? "identity" : "identities"} could not be checked; showing the last known state`);
  return { ...stored, identities, context: { ...stored.context, notes } };
}
