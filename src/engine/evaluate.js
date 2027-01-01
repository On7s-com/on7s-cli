// The two steps every scan goes through, wherever its state is kept. The CLI runs them on
// registry files and the web app on its database, so both reach the same conclusions.

import { classify } from "./agents.js";
import { checkBehaviour } from "./behaviour.js";
import { applyCoverage, isUnseen } from "./coverage.js";
import { reconcileDeclared } from "./declared.js";
import { diffIdentities, findings } from "./diff.js";
import { redactSnapshot } from "./redact.js";

// One source: what is its state now, and what changed? `previous` is null on a first scan,
// and `previousAt` is when it was made.
export function evaluateSource({ previous, previousAt, collected, at, removedWhy }) {
  const before = redactSnapshot({ identities: previous ?? [] }).identities;
  const snapshot = redactSnapshot(applyCoverage(before, collected, previousAt));
  const events = previous
    ? diffIdentities(before, snapshot.identities, at, { removedWhy })
    : [{ at, type: "baseline", source: snapshot.source, identities: snapshot.identities.length }];
  return { snapshot, events };
}

// All sources together: which agents are there, and what is wrong right now?
// `coverageBySource` has an entry for each source this scan managed to read.
export function evaluateOrg({ identities, agentsDoc, coverageBySource, now }) {
  const inventory = classify(identities, agentsDoc);
  const notAi = new Set(inventory.other.map((i) => i.id));
  const owned = new Set(inventory.agents.filter((a) => a.level === "confirmed").flatMap((a) => a.evidence));
  const couldObserve = (id) => {
    const source = id.split(":")[0];
    return coverageBySource.has(source) && !isUnseen(coverageBySource.get(source), id);
  };
  const declared = reconcileDeclared(agentsDoc, identities, { couldObserve, needsOwner: (id) => !notAi.has(id) && !owned.has(id) });
  const behaviour = checkBehaviour(agentsDoc, identities);
  return {
    inventory,
    findings: [...findings(identities, now), ...declared.findings, ...behaviour.findings],
    unchecked: behaviour.unchecked,
    declared: declared.summary,
    couldObserve,
  };
}
