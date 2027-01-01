// Who can start an agent, most open first.
export const STARTED_BY = {
  anyone: "anyone",
  unknown: "unknown",
  company: "everyone in the company",
  repo: "people with access to the repository",
  chosen: "chosen people",
  check: "people allowed by the workflow's own check",
  write: "people with write access",
  schedule: "schedule",
};
export const OPENNESS = [STARTED_BY.anyone, STARTED_BY.unknown, STARTED_BY.company, STARTED_BY.repo, STARTED_BY.chosen, STARTED_BY.check, STARTED_BY.write, STARTED_BY.schedule];
