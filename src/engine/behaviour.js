// Compares how an agent is expected to behave with how it did. An agent in agents.json can say:
//   "expected": { "started_by": ["issue_comment"], "models": ["claude-…"], "max_runs_per_day": 20 }
// The evidence is what the collectors saw: workflow runs, and the models a key was used with.
// It does not show what an agent did during a run.

import { severityFor } from "./diff.js";

/** GitHub's names for what starts a workflow, such as issue_comment. A name that can't exist would report every run. */
export const isStartName = (name) => /^[a-z]+(_[a-z]+)*$/.test(name);

const times = (n) => (n === 1 ? "once" : `${n} times`);

export function checkBehaviour(agentsDoc, identities = []) {
  const byId = new Map(identities.map((i) => [i.id, i]));
  const findings = [];
  // An expectation without evidence is a blind spot, not a pass. `keeps` has the findings about
  // which nothing is known now, as [type, identity]: one found earlier must stay.
  const unchecked = [];

  for (const agent of agentsDoc?.agents ?? []) {
    const { started_by: starts, models, max_runs_per_day: maxRuns } = agent.expected ?? {};
    const name = agent.name ?? agent.id;
    const push = (type, i, detail, subject) => findings.push({ type, severity: severityFor(type), identity: i.id, name, detail, subject });
    const skip = (what, why, types = [], about = []) => unchecked.push({ agent: agent.id, what, why, keeps: about.flatMap((i) => types.map((t) => [t, i.id])) });
    const members = (agent.identities ?? []).map((id) => byId.get(id)).filter((i) => i?.status === "active");

    if (starts || maxRuns != null) {
      const workflows = members.filter((i) => i.kind === "workflow_agent");
      if (!workflows.length) skip("how it is started", "none of its identities is an active workflow");
      for (const w of workflows) {
        const runs = w.activity?.runs;
        if (!runs) {
          skip(`runs of ${w.name}`, "the scan did not read the run history", ["unexpected_start", "unexpected_volume"], [w]);
          continue;
        }
        if (runs.count > runs.read) skip(`older runs of ${w.name}`, `only the latest ${runs.read} of ${runs.count} were read`);
        if (starts)
          for (const [event, n] of Object.entries(runs.events))
            if (!starts.includes(event)) push("unexpected_start", w, `started ${times(n)} by "${event}", which is not expected`, event);
        if (maxRuns != null && runs.busiest_day?.runs > maxRuns)
          push("unexpected_volume", w, `ran ${times(runs.busiest_day.runs)} on ${runs.busiest_day.day}; at most ${maxRuns} a day are expected`, "runs");
      }
    }

    if (models) {
      const measured = members.filter((i) => Array.isArray(i.activity?.models));
      if (!measured.length) skip("which models it uses", "none of its identities shows model use", ["unexpected_model"], members);
      for (const i of measured)
        for (const m of i.activity.models) if (!models.includes(m)) push("unexpected_model", i, `used the model ${m}, which is not expected`, m);
    }
  }
  return { findings, unchecked };
}
