#!/usr/bin/env node
// on7s scan: collect from each configured source, compare with the last snapshot,
// write the new snapshot, append change events, and write a short report.
//
// Layout of the registry directory (commit it to git; history is the audit trail):
//   snapshots/<source>.json   current observed state, stable order, no timestamps
//   events.jsonl              append-only log of changes
//   report.md                 latest scan: changes and standing findings

import { mkdir, readFile, readdir, writeFile, appendFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { agentLine, classify, evaluateOrg, evaluateSource, isStartName, missingFacts, redactKnownTokens, SEVERITY_RANK, suggestClaims } from "./engine/index.js";
import { loadAgents, saveAgents, claimAgent } from "./registry.js";
import { renderHtmlReport } from "./report-html.js";
import { formatWebhookPayload, sendWebhook, shouldNotify } from "./notify.js";
import { configuredSources, fileSources } from "./sources.js";
import { buildIngestPayload, uploadIngest } from "./upload.js";

const readJson = async (p) => JSON.parse(await readFile(p, "utf8"));
const snapshotPath = (dir, source) => join(dir, "snapshots", `${source}.json`);
// A list that is suddenly empty is more likely a mistake than a company without agents.
const hadAgents = async (dir, source) => {
  const path = snapshotPath(dir, source);
  return (await exists(path)) && (await readJson(path)).identities.length > 0;
};
// When each source was last scanned. Not in the snapshots: they only change when something else does.
const scansPath = (dir) => join(dir, "scans.json");
const exists = async (p) => readFile(p).then(() => true, () => false);

export async function scan({ dir, env = process.env, now = new Date(), fetchImpl, upload = false, ingestUrl, ingestToken } = {}) {
  await mkdir(join(dir, "snapshots"), { recursive: true });
  const at = now.toISOString();
  const results = [];
  const errors = [];

  const sources = configuredSources(env, await fileSources(dir));

  // One provider being down must not hide what the others show. A failed source keeps its
  // previous snapshot and is reported as not scanned.
  for (const source of sources) {
    try {
      const { mayBeEmpty, facts: _facts, asked: _asked, ...collected } = await source.collect(env, { now, fetchImpl });
      if (source.file && !collected.identities.length && !mayBeEmpty && (await hadAgents(dir, source.name)))
        throw new Error("it had agents before and has none now. If that is right, add `empty: true` to the file.");
      results.push(collected);
    } catch (err) {
      errors.push({ source: source.file ?? source.name, message: redactKnownTokens(err.message) });
    }
  }
  if (!results.length) throw new Error(errors.map((e) => `${e.source}: ${e.message}`).join("\n"));

  // Work everything out before writing anything, so a bad file cannot leave a half-updated
  // registry. Events go first: if a later write fails, a change is repeated, not lost.
  const agentsDoc = await loadAgents(dir);
  const scans = (await exists(scansPath(dir))) ? await readJson(scansPath(dir)) : {};
  const allEvents = [];
  const baselines = [];
  const snapshots = [];
  for (const collected of results) {
    const path = snapshotPath(dir, collected.source);
    const previous = (await exists(path)) ? (await readJson(path)).identities : null;
    const { snapshot, events } = evaluateSource({ previous, previousAt: scans[collected.source], collected, at, removedWhy: collected.removedWhy });
    if (!previous) baselines.push(collected.source);
    allEvents.push(...events);
    snapshots.push(snapshot);
  }
  const allIdentities = snapshots.flatMap((s) => s.identities);
  const coverageBySource = new Map(results.map((r) => [r.source, r.coverage]));
  const { inventory, findings: allFindings, declared, unchecked } = evaluateOrg({ identities: allIdentities, agentsDoc, coverageBySource, now });

  if (allEvents.length) await appendFile(join(dir, "events.jsonl"), allEvents.map((e) => JSON.stringify(e)).join("\n") + "\n");
  for (const s of snapshots) await writeFile(snapshotPath(dir, s.source), JSON.stringify(s, null, 2) + "\n");
  await writeFile(scansPath(dir), JSON.stringify({ ...scans, ...Object.fromEntries(snapshots.map((s) => [s.source, at])) }, null, 2) + "\n");
  await writeFile(
    join(dir, "report.md"),
    report({ at, results: snapshots, errors, inventory, events: allEvents, findings: allFindings, baselines, declared, unchecked }),
  );
  await writeFile(
    join(dir, "report.html"),
    renderHtmlReport({ at, results: snapshots, events: allEvents, findings: allFindings, identities: allIdentities, agentsDoc, errors, inventory }),
  );

  let uploadResult;
  if (upload) {
    const payload = await buildIngestPayload({
      at,
      results: snapshots,
      coverageBySource,
      errors,
      events: allEvents,
      agentsDoc,
    });
    uploadResult = await uploadIngest({
      ingestUrl: ingestUrl || env.ON7S_INGEST_URL,
      token: ingestToken || env.ON7S_INGEST_TOKEN,
      payload,
      fetchImpl,
    });
  }

  return {
    events: allEvents,
    findings: allFindings,
    errors,
    inventory,
    changed: allEvents.length > 0,
    ...(uploadResult !== undefined ? { upload: uploadResult } : {}),
  };
}

const cell = (value) => oneSafeLine(String(value ?? "")).replaceAll("|", "\\|");

function mdSection(heading, bodyLines) {
  if (!bodyLines.length) return [];
  return [`### ${heading}`, "", ...bodyLines, ""];
}

function report({ at, results, errors, inventory, events, findings, baselines, declared, unchecked = [] }) {
  const changes = events.filter((e) => e.type !== "baseline");
  const seriousCount = inventory.agents.filter((a) => a.risk === "critical" || a.risk === "high").length;
  const blindNotes = results.flatMap((r) => (r.context?.notes ?? []).map((n) => `  - **${r.source}** not seen: ${n}`));
  const blindCount = blindNotes.length + errors.length;

  const lines = [
    `# Agent scan, ${at.slice(0, 10)}`,
    "",
    "| Agents | Critical / High | Findings | Changes | Blind spots |",
    "| --- | --- | --- | --- | --- |",
    `| ${inventory.agents.length} | ${seriousCount} | ${findings.length} | ${changes.length} | ${blindCount} |`,
    "",
  ];
  for (const r of results) lines.push(oneSafeLine(`- **${r.source}**: ${r.identities.length} identities`));
  for (const e of errors) lines.push(oneSafeLine(`- **${e.source}**: not scanned: ${e.message.replace(/\s+/g, " ")}`));
  if (declared) {
    lines.push(
      oneSafeLine(`- **declared**: ${declared.declaredAgents} agents (${declared.claimedIdentities} claimed identities, ${declared.unclaimedActive} unclaimed active)`),
    );
  }
  for (const u of unchecked) lines.push(oneSafeLine(`- **not checked** for ${u.agent}: ${u.what} (${u.why})`));
  if (blindNotes.length) {
    lines.push("", ...mdSection(`Not seen / blind spots (${blindNotes.length})`, blindNotes.map(oneSafeLine)));
  }

  lines.push("", "## Changes", "");
  if (baselines.length) lines.push(oneSafeLine(`First scan for: ${baselines.join(", ")}. Recorded as the baseline.`), "");
  if (!changes.length && !baselines.length) lines.push("No changes since the last scan.");
  for (const e of changes) lines.push(oneSafeLine(`- \`${e.type}\` **${e.name}** (${e.identity})${describe(e)}`));

  lines.push("", ...inventoryLines(inventory), "", `## Standing findings (${findings.length})`, "");
  if (!findings.length) {
    lines.push("None.");
  } else {
    lines.push("| Severity | Type | Name | Detail |", "| --- | --- | --- | --- |");
    for (const f of findings) {
      lines.push(`| ${cell(f.severity ?? "medium")} | \`${cell(f.type)}\` | **${cell(f.name)}** | ${cell(f.detail)} |`);
    }
  }
  return lines.join("\n") + "\n";
}

// Names come from providers: none may become a link, an image, HTML or a line of its own.
const oneSafeLine = (line) => line.replace(/[\r\n]+/g, " ").replaceAll("<", "&lt;").replace(/\](?=[([:])/g, "&#93;");

function inventoryLines(inv) {
  const lines = [`## Agents (${inv.agents.length})`, ""];
  if (!inv.agents.length) {
    lines.push("None found.");
  } else {
    const bullet = (a) => oneSafeLine(`- [${a.risk}] **${a.name}** (${a.level}${a.owner ? `, ${a.owner}` : ", no owner"}): ${agentLine(a)}`);
    const serious = inv.agents.filter((a) => a.risk === "critical" || a.risk === "high");
    const medium = inv.agents.filter((a) => a.risk === "medium");
    const unknown = inv.agents.filter((a) => a.risk === "unknown");
    const low = inv.agents.filter((a) => a.risk === "low");

    if (serious.length) {
      lines.push(`### Critical & High (${serious.length})`, "");
      lines.push("| Risk | Agent | Owner | Path |", "| --- | --- | --- | --- |");
      for (const a of serious) {
        lines.push(`| **${cell(a.risk)}** | **${cell(a.name)}** | ${cell(a.owner ?? "no owner")} | ${cell(agentLine(a))} |`);
      }
      lines.push("");
    } else {
      lines.push("No critical or high-risk agents found.", "");
    }
    lines.push(...mdSection(`Medium agents (${medium.length})`, medium.map(bullet)));
    lines.push(...mdSection(`Unknown-risk agents — need owner (${unknown.length})`, unknown.map(bullet)));
    lines.push(...mdSection(`Low-risk agents (${low.length})`, low.map(bullet)));
  }
  lines.push(oneSafeLine(`Not agents: ${inv.ai_credentials.length} AI credentials, ${inv.related.length} related, ${inv.other.length} with no sign of AI.`));
  for (const s of inv.suggested_links) lines.push(oneSafeLine(`- Possibly one agent, please confirm: ${s.ids.join(" + ")} (${s.why.join("; ")})`));
  return lines;
}

function describe(e) {
  switch (e.type) {
    case "identity_added": return `: new${e.created_by ? `, created by ${e.created_by}` : ""}, grants ${e.grants.join(", ") || "none"}. What is it for, and who owns it?`;
    case "renamed": return `: was "${e.from}"`;
    case "status_changed": return `: ${e.from} → ${e.to}`;
    case "grants_changed": return `: added [${e.added.join(", ")}], removed [${e.removed.join(", ")}]`;
    case "creator_left": return `: creator ${e.created_by} is no longer in the org`;
    case "became_unused": return `: no usage in the last ${e.window_days} days`;
    case "became_active": return `: first use seen (${e.models.join(", ")})`;
    case "identity_removed": return `: gone (was ${e.last_status})${e.reason ? `. ${e.reason}` : ""}`;
    case "flag_raised": return `: ${e.flag}, ${e.detail}`;
    case "unknown_changed": return `: no longer known [${e.added.join(", ")}], now known [${e.removed.join(", ")}]`;
    case "triggers_changed":
    case "files_changed": return `: added [${e.added.join(", ")}], removed [${e.removed.join(", ")}]`;
    default: return "";
  }
}

/** Reads one source file and says how On7s understands it. Saves nothing. Only a service is contacted. */
export async function testSource(dir, name, now = new Date(), { env = process.env, fetchImpl } = {}) {
  const files = await fileSources(dir);
  const wanted = files.filter((f) => f.name === name || f.file === name);
  if (!wanted.length)
    throw new Error(`There is no ${name}.yaml in ${join(dir, "sources")}.${files.length ? ` It has: ${files.map((f) => f.file).join(", ")}.` : ""}`);
  const { facts, identities, context, asked } = await wanted[0].collect(env, { now, fetchImpl }).catch((err) => {
    throw err.address ? new Error(`${wanted[0].file}: asked ${err.address}, and ${err.message}`) : err;
  });
  const { agents } = classify(identities);
  const active = facts.filter((f) => f.active !== false);
  const counts = new Map();
  for (const f of active) for (const m of missingFacts(f)) counts.set(m, (counts.get(m) ?? 0) + 1);

  const lines = [
    `${wanted[0].file} is valid. Nothing was saved, and On7s ${asked ? `only asked ${asked.address} (${asked.pages} ${asked.pages === 1 ? "page" : "pages"})` : "contacted nobody"}.`,
    "",
    `${agents.length} active ${agents.length === 1 ? "agent" : "agents"}${facts.length > active.length ? `, and ${facts.length - active.length} not active` : ""}.`,
  ];
  for (const a of agents.slice(0, 5)) lines.push(`- [${a.risk}] ${a.name} (${a.level}${a.owner ? `, ${a.owner}` : ", no owner"}): ${agentLine(a)}`);
  if (agents.length > 5) lines.push(`- and ${agents.length - 5} more`);
  if (counts.size) {
    lines.push("", "Not known:");
    for (const [what, n] of counts) lines.push(`- ${what}: ${n} of ${active.length}`);
    const unrated = agents.filter((a) => a.risk === "unknown").length;
    if (unrated) lines.push(`So the risk of ${unrated} ${unrated === 1 ? "agent is" : "agents is"} unknown.`);
  }
  lines.push("", "The report will also say it can't see:", ...context.notes.map((n) => `- ${n}`));
  return { agents, lines };
}

export async function initRegistry(dir = "registry") {
  await mkdir(join(dir, "snapshots"), { recursive: true });
  const existing = await loadAgents(dir);
  if (!existing) await saveAgents(dir, { agents: [] });
  return { dir, createdAgentsFile: !existing };
}

async function readSnapshots(dir) {
  const snapDir = join(dir, "snapshots");
  let files = [];
  try {
    files = (await readdir(snapDir)).filter((f) => f.endsWith(".json")).sort();
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  return Promise.all(files.map((f) => readJson(join(snapDir, f))));
}

// The five-level view of the last scan. Reads the registry only.
export async function listAgents(dir = "registry") {
  const [snaps, agentsDoc] = await Promise.all([readSnapshots(dir), loadAgents(dir)]);
  return classify(snaps.flatMap((s) => s.identities ?? []), agentsDoc);
}

export async function listIdentities(dir = "registry") {
  const snaps = await readSnapshots(dir);
  const agentsDoc = await loadAgents(dir);
  const ownerByIdentity = new Map();
  for (const agent of agentsDoc?.agents ?? []) {
    for (const id of agent.identities ?? []) ownerByIdentity.set(id, agent);
  }

  const items = [];
  for (const snap of snaps) {
    for (const i of snap.identities ?? []) {
      const agent = ownerByIdentity.get(i.id);
      items.push({
        id: i.id,
        source: i.source,
        name: i.name,
        status: i.status,
        created_at: i.created_at ?? null,
        created_by: i.created_by ?? null,
        grants: i.grants ?? [],
        details: i.details ?? {},
        agent_id: agent?.id ?? null,
        owner: agent?.owner ?? i.details?.owner ?? null,
      });
    }
  }
  return items;
}

// What the owner expects of an agent, from the claim flags. undefined: nothing was said.
export function expectedFrom(opts) {
  const names = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
  const max = opts["max-runs-per-day"];
  if (max !== undefined && !/^\d+$/.test(max)) throw new Error("--max-runs-per-day must be a whole number.");
  const wrong = names(opts["expect-started-by"] ?? "").find((n) => !isStartName(n));
  if (wrong) throw new Error(`--expect-started-by: "${wrong}" can't start a workflow. Use names such as issue_comment.`);
  const expected = {
    ...(opts["expect-started-by"] !== undefined ? { started_by: names(opts["expect-started-by"]) } : {}),
    ...(opts["expect-models"] !== undefined ? { models: names(opts["expect-models"]) } : {}),
    ...(max !== undefined ? { max_runs_per_day: Number(max) } : {}),
  };
  return Object.keys(expected).length ? expected : undefined;
}

function parseFlags(args) {
  const opts = {};
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const val = args[i + 1] && !args[i + 1].startsWith("--") ? args[++i] : "true";
      opts[key] = val;
    } else {
      positional.push(a);
    }
  }
  return { opts, positional };
}

// Quotes a word for the shell, so that names and placeholders are taken literally.
const shellWord = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replaceAll("'", "'\\''")}'`);

// The command that accepts a suggestion, written so that it can be pasted and run.
export function claimCommand(s, dir, script = process.argv[1] ?? "src/cli.js", cwd = process.cwd()) {
  const run = script.endsWith("/on7s") ? ["on7s"] : ["node", relative(cwd, script)];
  return [...run, "claim", dir, "--id", s.id, "--owner", s.owner, "--purpose", "<purpose>", "--identity", s.identities.join(",")]
    .map(shellWord).join(" ");
}

async function interactiveClaim(dir) {
  const [items, agentsDoc] = await Promise.all([listIdentities(dir), loadAgents(dir)]);
  const suggestions = suggestClaims(items, agentsDoc);
  if (!suggestions.length) {
    console.log("No unclaimed active identities found.");
    return;
  }
  const { createInterface } = await import("node:readline/promises");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    for (const s of suggestions) {
      console.log(`\n${s.id} (${s.sources.join(", ")}) [${s.confidence}]`);
      for (const r of s.reasons) console.log(`  - ${r}`);
      console.log(`  identities: ${s.identities.join(", ")}`);
      const ans = (await rl.question("Claim this agent? [y/N] ")).trim().toLowerCase();
      if (ans !== "y" && ans !== "yes") continue;
      const defaultOwner = s.owner.startsWith("<") ? "" : s.owner;
      const owner = (await rl.question(`Owner email${defaultOwner ? ` [${defaultOwner}]` : ""}: `)).trim() || defaultOwner;
      const purpose = (await rl.question("Purpose: ")).trim();
      const grantsRaw = (await rl.question("Intended grants (comma-separated, optional): ")).trim();
      const agent = await claimAgent(dir, {
        id: s.id,
        owner: owner || null,
        purpose: purpose || null,
        identities: s.identities,
        ...(grantsRaw ? { intended_grants: grantsRaw.split(",").map((g) => g.trim()).filter(Boolean) } : {}),
      });
      console.log(`Claimed "${agent.id}" in ${dir}/agents.json.`);
    }
  } finally {
    rl.close();
  }
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("/on7s")) {
  const [cmd, ...rest] = process.argv.slice(2);
  const { opts, positional } = parseFlags(rest);
  const dir = positional[0] || "registry";

  if (cmd === "init") {
    initRegistry(dir)
      .then((r) => {
        console.log(`Initialized registry at ${r.dir}/ (${r.createdAgentsFile ? "created agents.json" : "kept existing agents.json"}).`);
      })
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "list") {
    listIdentities(dir)
      .then((items) => {
        if (opts.format === "json") {
          console.log(JSON.stringify(items, null, 2));
          return;
        }
        if (!items.length) {
          console.log(`No snapshots found in ${dir}/snapshots. Run \`on7s scan ${dir}\` first.`);
          return;
        }
        for (const item of items) {
          const ownerTag = item.owner ? `owner=${item.owner}` : "UNCLAIMED";
          console.log(`${item.id}\t${item.status}\t${item.name}\t${ownerTag}`);
        }
      })
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "agents") {
    listAgents(dir)
      .then((inv) => {
        if (opts.format === "json") {
          console.log(JSON.stringify(inv, null, 2));
          return;
        }
        console.log(inventoryLines(inv).join("\n"));
      })
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "scan") {
    scan({
      dir,
      upload: opts.upload === "true",
      ingestUrl: opts["ingest-url"],
    })
      .then(async (r) => {
        for (const e of r.errors) console.error(`warning: ${e.source} was not scanned: ${e.message}`);
        const webhookUrl = opts.webhook || process.env.ON7S_WEBHOOK_URL;
        if (webhookUrl && shouldNotify({ events: r.events, findings: r.findings, errors: r.errors, always: opts["notify-always"] === "true" })) {
          await sendWebhook(webhookUrl, formatWebhookPayload({ at: new Date().toISOString(), events: r.events, findings: r.findings, errors: r.errors }));
        }
        if (opts.format === "json") {
          console.log(JSON.stringify({ dir, ...r }, null, 2));
        } else {
          console.log(`${r.events.length} events, ${r.findings.length} standing findings. See ${dir}/report.md.`);
          if (r.upload) {
            console.log(
              `Uploaded ingest ${r.upload.ingest_id} (${r.upload.identities_upserted} identities, ${r.upload.findings_open} open findings).`,
            );
          }
        }
        const hasDrift = r.events.some((e) => e.type !== "baseline");
        if (opts["fail-on-findings"] === "true" && r.findings.length > 0) process.exit(1);
        if (opts["fail-on-changes"] === "true" && hasDrift) process.exit(1);
        if (opts["fail-on-severity"]) {
          const threshold = SEVERITY_RANK[opts["fail-on-severity"]];
          if (!threshold) throw new Error(`Unknown severity: ${opts["fail-on-severity"]}`);
          if (r.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 2) >= threshold)) process.exit(1);
        }
        // Everything that could be scanned was written; 3 tells callers it is not the full picture.
        if (r.errors.length) process.exitCode = 3;
      })
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "source" && positional[0] === "test" && positional[1]) {
    testSource(positional[2] ?? "registry", positional[1])
      .then((r) => console.log(opts.format === "json" ? JSON.stringify(r.agents, null, 2) : r.lines.join("\n")))
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "suggest") {
    Promise.all([listIdentities(dir), loadAgents(dir)])
      .then(([items, agentsDoc]) => {
        const suggestions = suggestClaims(items, agentsDoc).map((s) => ({ ...s, command: claimCommand(s, dir) }));
        if (opts.format === "json") {
          console.log(JSON.stringify(suggestions, null, 2));
          return;
        }
        if (!suggestions.length) {
          console.log("No unclaimed active identities to suggest.");
          return;
        }
        for (const s of suggestions) {
          console.log(`# ${s.id} (${s.sources.join(", ")}) [${s.confidence}]`);
          for (const r of s.reasons) console.log(`  - ${r}`);
          console.log(s.command);
        }
      })
      .catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
  } else if (cmd === "claim") {
    if (opts.interactive === "true") {
      interactiveClaim(dir).catch((err) => {
        console.error(err.message);
        process.exit(1);
      });
    } else {
      // `suggest` leaves these for a person to fill in; stored as they are, they would count as answers.
      for (const field of ["owner", "purpose"])
        if (/^<.*>$/.test(opts[field] ?? "")) {
          console.error(`Replace ${opts[field]} with the real ${field}.`);
          process.exit(1);
        }
      let expected;
      try {
        expected = expectedFrom(opts);
      } catch (err) {
        console.error(err.message);
        process.exit(1);
      }
      claimAgent(dir, {
        expected,
        id: opts.id,
        name: opts.name,
        owner: opts.owner,
        purpose: opts.purpose,
        autonomy: opts.autonomy,
        identities: opts.identity ? opts.identity.split(",").map((s) => s.trim()).filter(Boolean) : [],
        ...(opts.grants !== undefined
          ? { intended_grants: opts.grants.split(",").map((s) => s.trim()).filter(Boolean) }
          : {}),
      })
        .then((agent) => {
          console.log(`Claimed agent "${agent.id}" (${agent.identities.length} identities) in ${dir}/agents.json.`);
        })
        .catch((err) => {
          console.error(err.message);
          process.exit(1);
        });
    }
  } else {
    console.error(
      [
        "usage:",
        "  on7s init [registry-dir]",
        "  on7s scan [registry-dir] [--format json] [--fail-on-findings] [--fail-on-changes] [--fail-on-severity <level>] [--webhook <url>] [--upload] [--ingest-url <url>]",
        "  on7s source test <name> [registry-dir] [--format json]",
        "  on7s agents [registry-dir] [--format json]",
        "  on7s list [registry-dir] [--format json]",
        "  on7s suggest [registry-dir] [--format json]",
        "  on7s claim [registry-dir] --interactive | --id <agent> --owner <email> --purpose <text> --identity <id1,id2> [--grants <g1,g2>] [--expect-started-by <event1,event2>] [--expect-models <m1,m2>] [--max-runs-per-day <n>]",
      ].join("\n"),
    );
    process.exit(2);
  }
}
