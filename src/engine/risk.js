// The one rule for how risky an agent is. A source reports facts; only this decides.

import { STARTED_BY } from "./levels.js";

/** Worst first. "unknown" comes before "low": it may be worse, so it must get noticed. */
export const RISKS = ["critical", "high", "medium", "unknown", "low"];

/** Can outsiders influence it? */
export const isOpen = ({ startedBy, outsideText }) => startedBy === STARTED_BY.anyone || outsideText === true;
/** The same, or not known. */
export const maybeOpen = (a) => isOpen(a) || a.startedBy === STARTED_BY.unknown || a.outsideText === null;

/**
 * `powerful`: it can change code or something else that matters, or use a secret other than
 * a model key. `writes`: it can change something smaller. `readsPrivate`: it can read data
 * that outsiders must not see. Pass null for what is not known.
 *
 * What is known sets the least it can be. Only an agent that is known to be harmless is low.
 */
export function rateAgent({ startedBy, outsideText, powerful, writes, readsPrivate = false }) {
  if (powerful && startedBy === STARTED_BY.anyone) return "critical";
  // Outsiders can get private data out by asking for it, or through text the agent reads.
  if ((powerful || readsPrivate) && isOpen({ startedBy, outsideText })) return "high";
  if (powerful || writes) return "medium";
  if (powerful !== false || writes !== false) return "unknown";
  return readsPrivate !== false && maybeOpen({ startedBy, outsideText }) ? "unknown" : "low";
}
