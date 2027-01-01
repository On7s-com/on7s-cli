// Generates a zero-dependency, self-contained, tabbed HTML report (report.html)
// alongside report.md so teams can focus on critical items first without scrolling a giant page.

import { agentFixes, agentPath, posture } from "./engine/index.js";

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const riskClass = (risk) => (risk === "critical" || risk === "high" ? "danger" : risk === "low" ? "ok" : "warn");
const fmtPct = (p) => (p === null ? "—" : `${p}%`);
const OVERVIEW_CAP = 3;
const AGENTS_PAGE_SIZE = 25;

function pathCard(a, findings) {
  const stages = agentPath(a);
  const detailsRows = stages
    .map((st) => `<div class="kv-row"><dt><span class="kv-dot ${st.tone}"></span>${esc(st.label)}</dt><dd>${esc(st.text)}${st.sub ? ` <span class="meta">(${esc(st.sub)})</span>` : ""}</dd></div>`)
    .join("");
  const fixList = agentFixes(a, findings);
  const fixes = fixList
    .map((f) => `<div class="fix-inline"><strong>${esc(f.title)}</strong> <code>${esc(f.type)}</code><ol>${f.steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol></div>`)
    .join("");
  const slug = String(a.name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "agent";
  const claimCmd = `on7s claim --id ${slug} --owner <email> --purpose <purpose> --identity ${(a.evidence ?? []).join(",")}`;
  const claim = a.owner
    ? ""
    : `<div class="claim-inline"><div class="claim-head"><span class="meta">Unclaimed agent${a.suggested_owners?.length ? ` · suggested owners: <strong>${esc(a.suggested_owners.join(", "))}</strong>` : ""}</span><button class="copy-btn" type="button" data-copy="${esc(claimCmd)}">Copy claim command</button></div><code class="claim-cmd">${esc(claimCmd)}</code></div>`;
  const ownerMeta = a.owner ? esc(a.owner) : "no owner";
  const credsCount = (a.credentials ?? []).length;
  const reachCount = (a.reach ?? []).length;
  const metaRight = `${ownerMeta} · ${credsCount} ${credsCount === 1 ? "cred" : "creds"} · ${reachCount} reach`;
  const search = esc([a.name, a.risk, a.owner ?? "", ...(a.credentials ?? []), ...(a.reach ?? []), ...(a.suggested_owners ?? [])].join(" ").toLowerCase());
  const riskGroup = a.risk === "critical" || a.risk === "high" ? "serious" : a.risk;
  return `<details class="agent agent-row" data-risk="${esc(riskGroup)}" data-search="${search}"><summary class="agent-sum"><span class="pill ${riskClass(a.risk)}">${esc(a.risk)}</span><strong class="agent-title">${esc(a.name)}</strong><span class="agent-meta">${metaRight}</span></summary><div class="agent-body"><dl class="kv-list">${detailsRows}</dl>${claim}${fixes}</div></details>`;
}

function renderFindingItem(f) {
  const cls = f.severity === "critical" || f.severity === "high" ? "danger" : f.severity === "low" ? "ok" : "warn";
  return `<li><span class="pill ${cls}">${esc(f.severity || "medium")}</span> <code>${esc(f.type)}</code> <strong>${esc(f.name)}</strong>: ${esc(f.detail)}</li>`;
}

function overviewPanel(inv, findings, results, errors, events) {
  const blind = results.reduce((n, r) => n + (r.context?.notes?.length ?? 0), 0) + errors.length;
  const p = inv ? posture({ inventory: inv, findings, blindSpots: blind }) : null;
  const o = p?.orphaned ?? { creator_gone: 0, org_wide: 0, scope_exceeded: 0 };
  const tile = (label, value, note, tone) =>
    `<div class="card tile ${tone}"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="meta">${esc(note)}</div></div>`;

  const bits = [];
  if (p?.attack_paths) bits.push(`${p.attack_paths} critical/high attack ${p.attack_paths === 1 ? "path needs" : "paths need"} attention`);
  if (p?.unknown_risk) bits.push(`${p.unknown_risk} ${p.unknown_risk === 1 ? "agent has" : "agents have"} unknown risk until an owner declares the facts`);
  const orphaned = o.creator_gone + o.org_wide + o.scope_exceeded;
  if (orphaned) bits.push(`${orphaned} orphaned or excess-access ${orphaned === 1 ? "item" : "items"}`);
  if (events.length) bits.push(`${events.length} ${events.length === 1 ? "change" : "changes"} since the last scan`);
  if (p?.blind_spots) bits.push(`${p.blind_spots} blind ${p.blind_spots === 1 ? "spot" : "spots"} not read`);
  const tone = p?.attack_paths ? "danger" : orphaned || p?.unknown_risk || p?.blind_spots ? "warn" : "ok";
  const summaryText = bits.length ? bits.join(" · ") : "No critical paths, no changes, and no blind spots.";

  const seriousAgents = (inv?.agents ?? []).filter((a) => a.risk === "critical" || a.risk === "high");
  const seriousFindings = findings.filter((f) => f.severity === "critical" || f.severity === "high");

  const scorecardHtml = p ? `<h2>Governance scorecard</h2>
      <div class="grid">
        ${tile("Ownership coverage", fmtPct(p.ownership.pct), `${p.ownership.owned} of ${p.ownership.total} agents and AI keys have an owner`, p.ownership.pct === 100 ? "ok" : "warn")}
        ${tile("Critical / high attack paths", p.attack_paths, `${p.unknown_risk} more agents with unknown risk until an owner declares the facts`, p.attack_paths ? "danger" : "ok")}
        ${tile("Orphaned & excess access", orphaned, `${o.creator_gone} keys whose creator left, ${o.org_wide} org-wide, ${o.scope_exceeded} beyond declared scope`, orphaned ? "warn" : "ok")}
        ${tile("Blind spots", p.blind_spots, p.blind_spots ? "things this scan could not read; open Blind spots tab" : "everything the token covers was read", p.blind_spots ? "warn" : "ok")}
      </div>
      <div class="takeaway ${tone}"><strong>Summary:</strong> ${esc(summaryText)}</div>` : "";

  const errHtml = errors.length
    ? `<div class="sub-block"><h3>Incomplete scan</h3><ul class="list">${errors.map((e) => `<li>${esc(e.source)} was not scanned: ${esc(e.message)}</li>`).join("")}</ul></div>`
    : "";

  const critAgentsShown = seriousAgents.slice(0, OVERVIEW_CAP);
  const critAgentsMore = seriousAgents.length > OVERVIEW_CAP ? `<p class="meta" style="margin-top:8px;">Showing top ${OVERVIEW_CAP} of ${seriousAgents.length} critical/high agents. <button class="link-btn" type="button" data-goto="agents" data-goto-filter="serious">See all ${seriousAgents.length} critical/high &rarr;</button></p>` : "";
  const critAgentsHtml = `<div class="sub-block">
      <div class="block-head"><h3>Critical &amp; High agents (${seriousAgents.length})</h3>${inv?.agents?.length ? `<button class="link-btn" type="button" data-goto="agents" data-goto-filter="serious">View all ${seriousAgents.length ? `${seriousAgents.length} critical/high` : `${inv.agents.length} agents`} &rarr;</button>` : ""}</div>
      ${critAgentsShown.length ? critAgentsShown.map((a) => pathCard(a, findings)).join("") + critAgentsMore : '<p class="meta">No critical or high-risk agents found. Check the Agents tab for medium, unknown, or low items.</p>'}
    </div>`;

  const critFindingsShown = seriousFindings.slice(0, OVERVIEW_CAP);
  const critFindingsMore = seriousFindings.length > OVERVIEW_CAP ? `<p class="meta" style="margin-top:8px;">Showing top ${OVERVIEW_CAP} of ${seriousFindings.length} critical/high issues. <button class="link-btn" type="button" data-goto="issues">See all ${seriousFindings.length} &rarr;</button></p>` : "";
  const critFindingsHtml = `<div class="sub-block">
      <div class="block-head"><h3>Critical &amp; High issues (${seriousFindings.length})</h3>${findings.length ? `<button class="link-btn" type="button" data-goto="issues">View all ${findings.length} issues &rarr;</button>` : ""}</div>
      ${critFindingsShown.length ? `<ul class="list">${critFindingsShown.map(renderFindingItem).join("")}</ul>` + critFindingsMore : '<p class="meta">No critical or high-severity issues.</p>'}
    </div>`;

  return `${scorecardHtml}${errHtml}${critAgentsHtml}${critFindingsHtml}`;
}

function agentsPanel(inv, findings) {
  if (!inv) return '<p class="meta">No agent inventory available.</p>';
  const mainAgents = inv.agents.filter((a) => a.risk !== "low");
  const lowAgents = inv.agents.filter((a) => a.risk === "low");
  const countSerious = inv.agents.filter((a) => a.risk === "critical" || a.risk === "high").length;
  const countUnknown = inv.agents.filter((a) => a.risk === "unknown").length;
  const countMedium = inv.agents.filter((a) => a.risk === "medium").length;
  const links = inv.suggested_links.map((s) => `<li>Possibly one agent, please confirm: ${esc(s.ids.join(" + "))} <span class="meta">${esc(s.why.join("; "))}</span></li>`);
  const controls = inv.agents.length ? `<div class="controls agent-controls">
        <input id="agent-q" type="search" placeholder="Search agents, credentials, reach, owners..." />
        <div class="chips" role="tablist" aria-label="Filter agents by risk">
          <button class="chip active" type="button" data-filter="all">All (${inv.agents.length})</button>
          <button class="chip" type="button" data-filter="serious">Critical / High (${countSerious})</button>
          <button class="chip" type="button" data-filter="unknown">Unknown (${countUnknown})</button>
          <button class="chip" type="button" data-filter="medium">Medium (${countMedium})</button>
          <button class="chip" type="button" data-filter="low">Low (${lowAgents.length})</button>
        </div>
      </div>` : "";
  const lowBlock = lowAgents.length
    ? `<details id="low-agents" class="group-box"><summary>Low-risk agents (${lowAgents.length}) — collapsed by default</summary><div class="group-body">${lowAgents.map((a) => pathCard(a, findings)).join("")}</div></details>`
    : "";
  return `<p class="panel-desc">Every AI agent found — showing who can start it, its credentials, and what it can reach. Riskiest items first.</p>
      ${controls}
      <div id="agent-cards">${mainAgents.map((a) => pathCard(a, findings)).join("")}</div>
      <div id="agent-pager" class="pager" hidden></div>
      ${lowBlock}
      ${inv.agents.length ? '<p id="agent-empty" class="meta" hidden>No matching agents.</p>' : "<p>None found.</p>"}
      ${links.length ? `<ul class="list" style="margin-top:12px;">${links.join("")}</ul>` : ""}
      <p class="meta">Not agents: ${inv.ai_credentials.length} AI credentials, ${inv.related.length} related, ${inv.other.length} with no sign of AI.</p>`;
}

function issuesPanel(findings) {
  if (!findings.length) return '<p class="meta">No standing findings.</p>';
  const byType = new Map();
  for (const f of findings) byType.set(f.type, (byType.get(f.type) ?? 0) + 1);
  const typeChips = [...byType.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([type, count]) => `<span class="type-pill"><code>${esc(type)}</code> <b>${count}</b></span>`)
    .join("");

  const serious = findings.filter((f) => f.severity === "critical" || f.severity === "high");
  const medium = findings.filter((f) => !f.severity || f.severity === "medium");
  const low = findings.filter((f) => f.severity === "low");

  const group = (label, tone, list, open) => list.length
    ? `<details class="group-box ${tone}"${open ? " open" : ""}><summary>${esc(label)} (${list.length})</summary><ul class="list group-list" data-paginate>${list.map(renderFindingItem).join("")}</ul></details>`
    : "";

  return `<p class="panel-desc">Standing findings grouped by severity. Critical &amp; High expand by default; click any group to inspect more.</p>
      <div class="type-row">${typeChips}</div>
      ${group("Critical & High", "danger", serious, true)}
      ${group("Medium", "warn", medium, serious.length === 0)}
      ${group("Low", "ok", low, false)}`;
}

function changesPanel(events) {
  if (!events.length) return '<p class="panel-desc">No changes since the last scan.</p>';
  const items = events.map((e) => {
    const label = e.type === "baseline"
      ? `${e.source}: baseline recorded (${e.identities ?? 0} identities)`
      : `${e.source ?? ""}: ${e.name ?? e.identity ?? ""}${e.reason ? ` — ${e.reason}` : ""}`;
    return `<li><span class="pill ${e.type === "identity_removed" || e.type === "flag_raised" ? "danger" : "warn"}">${esc(e.type)}</span> ${esc(label)}</li>`;
  }).join("");
  return `<p class="panel-desc">New, removed, or modified identities and flags since the previous scan.</p>
      <ul class="list" data-paginate>${items}</ul>`;
}

function blindPanel(results, errors) {
  const errItems = errors.map((e) => `<li><span class="pill danger">error</span> <strong>${esc(e.source)}</strong>: ${esc(e.message)}</li>`);
  const notes = results.flatMap((r) => (r.context?.notes ?? []).map((n) => `<li><strong>${esc(r.source)}</strong>: ${esc(n)}</li>`));
  const all = [...errItems, ...notes];
  if (!all.length) return '<p class="panel-desc">Everything the token covers was read with no blind spots.</p>';
  return `<p class="panel-desc">Areas this scan could not read. Always shown explicitly so missing access is never mistaken for safe.</p>
      <ul class="list" data-paginate>${all.join("")}</ul>`;
}

export function renderHtmlReport({ at, results, events, findings, identities = [], agentsDoc = null, errors = [], inventory = null }) {
  const ownerByIdentity = new Map();
  for (const agent of agentsDoc?.agents ?? []) {
    for (const id of agent.identities ?? []) ownerByIdentity.set(id, agent);
  }

  const rows = identities.map((i) => {
    const agent = ownerByIdentity.get(i.id);
    return {
      id: i.id,
      source: i.source,
      kind: i.kind,
      name: i.name,
      status: i.status,
      grants: (i.grants ?? []).join(", ") || "none",
      owner: agent?.owner ?? i.details?.owner ?? "",
      agentName: agent?.name ?? "",
      flags: (i.flags ?? []).map((f) => f.type),
    };
  });

  const payload = JSON.stringify({ rows }).replaceAll("<", "\\u003c");
  const blindCount = results.reduce((n, r) => n + (r.context?.notes?.length ?? 0), 0) + errors.length;
  const agentCount = inventory?.agents?.length ?? 0;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>On7s Agent Inventory — ${esc(at.slice(0, 10))}</title>
  <style>
    :root {
      --bg: #0b0d12; --card: #131722; --border: #232938;
      --text: #e8ecf4; --muted: #8b95a7; --accent: #6ee7b7;
      --warn: #fbbf24; --danger: #f87171;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    main { max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; }
    header { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }
    h1 { font-size: 1.5rem; margin: 0; letter-spacing: -0.02em; }
    h2 { font-size: 1.05rem; margin: 0 0 12px; }
    h3 { font-size: 1rem; margin: 0; }
    .meta { color: var(--muted); font-size: 0.9rem; }
    .panel-desc { margin: 0 0 14px; color: var(--muted); font-size: 0.9rem; }
    .tabs { position: sticky; top: 0; z-index: 10; display: flex; gap: 6px; flex-wrap: wrap; padding: 10px 0; margin-bottom: 20px; background: rgba(11, 13, 18, 0.94); backdrop-filter: blur(8px); border-bottom: 1px solid var(--border); }
    .tab-btn { display: inline-flex; align-items: center; gap: 6px; background: var(--card); color: var(--muted); border: 1px solid var(--border); border-radius: 9px; padding: 8px 13px; font-size: 0.85rem; font-weight: 600; cursor: pointer; font-family: inherit; }
    .tab-btn:hover { color: var(--text); border-color: #344058; }
    .tab-btn.active { color: var(--accent); border-color: rgba(110, 231, 183, 0.5); background: rgba(110, 231, 183, 0.1); }
    .tab-count { font-size: 0.72rem; padding: 1px 6px; border-radius: 999px; background: rgba(255, 255, 255, 0.08); color: inherit; }
    .tab-panel[hidden] { display: none; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 14px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .card .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .card .value { font-size: 1.75rem; font-weight: 700; margin-top: 4px; }
    .takeaway { border: 1px solid var(--border); border-left-width: 4px; border-radius: 10px; padding: 12px 16px; background: var(--card); font-size: 0.92rem; }
    .takeaway.ok { border-left-color: var(--accent); } .takeaway.warn { border-left-color: var(--warn); } .takeaway.danger { border-left-color: var(--danger); }
    .sub-block { margin-top: 26px; }
    .block-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
    .link-btn { background: transparent; border: 0; color: var(--accent); font-weight: 600; font-size: 0.86rem; cursor: pointer; font-family: inherit; padding: 0; }
    .link-btn:hover { text-decoration: underline; }
    .controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
    .agent-controls input { flex: 1 1 240px; min-width: 0; }
    .chips { display: flex; gap: 6px; flex-wrap: wrap; }
    .chip { background: var(--card); color: var(--muted); border: 1px solid var(--border); border-radius: 999px; padding: 5px 11px; font-size: 0.8rem; font-weight: 600; cursor: pointer; font-family: inherit; }
    .chip.active { color: var(--accent); border-color: rgba(110, 231, 183, 0.5); background: rgba(110, 231, 183, 0.1); }
    .type-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .type-pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--card); font-size: 0.78rem; color: var(--muted); }
    input, select { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 0.88rem; vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; border: 1px solid var(--border); }
    .pill.ok { color: var(--accent); border-color: rgba(110, 231, 183, 0.3); }
    .pill.warn { color: var(--warn); border-color: rgba(251, 191, 36, 0.35); }
    .pill.danger { color: var(--danger); border-color: rgba(248, 113, 113, 0.35); }
    .list { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 18px; margin: 0; list-style: none; }
    .list li + li { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); }
    .tile.ok { border-color: rgba(110, 231, 183, 0.35); } .tile.warn { border-color: rgba(251, 191, 36, 0.4); } .tile.danger { border-color: rgba(248, 113, 113, 0.5); }
    .agent-row { margin: 0; border-bottom: 1px solid var(--border); background: var(--card); }
    .agent-row:first-child { border-top: 1px solid var(--border); border-top-left-radius: 10px; border-top-right-radius: 10px; }
    .agent-row:last-child { border-bottom-left-radius: 10px; border-bottom-right-radius: 10px; }
    .agent-row[open] { background: #161c2a; }
    .agent-sum { display: flex; align-items: center; gap: 12px; padding: 12px 16px; cursor: pointer; list-style: none; }
    .agent-sum::-webkit-details-marker { display: none; }
    .agent-sum::after { content: "▸"; color: var(--muted); font-size: 0.85rem; transition: transform 0.15s ease; }
    .agent-row[open] > .agent-sum::after { transform: rotate(90deg); }
    .agent-sum:hover { background: rgba(255, 255, 255, 0.03); }
    .agent-title { flex: 1 1 auto; min-width: 0; font-size: 0.94rem; color: #f0f4fa; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .agent-meta { flex: 0 0 auto; font-size: 0.82rem; color: var(--muted); white-space: nowrap; }
    @media (max-width: 680px) { .agent-meta { display: none; } .agent-title { white-space: normal; } }
    .agent-body { padding: 4px 16px 16px 16px; border-top: 1px solid rgba(35, 41, 56, 0.8); }
    .kv-list { margin: 8px 0 0; }
    .kv-row { display: grid; grid-template-columns: 120px 1fr; gap: 12px; padding: 8px 0; border-bottom: 1px solid rgba(35, 41, 56, 0.55); font-size: 0.9rem; }
    .kv-row:last-child { border-bottom: 0; }
    .kv-row dt { display: flex; align-items: center; gap: 8px; color: #9aa8c2; font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .kv-row dd { margin: 0; color: #edf1f7; line-height: 1.48; overflow-wrap: anywhere; }
    @media (max-width: 600px) { .kv-row { grid-template-columns: 1fr; gap: 3px; } }
    .kv-dot { width: 8px; height: 8px; border-radius: 999px; flex: 0 0 auto; background: #64748b; }
    .kv-dot.ok { background: var(--accent); } .kv-dot.warn { background: var(--warn); } .kv-dot.danger { background: var(--danger); }
    .claim-inline { margin-top: 12px; padding: 10px 12px; border-radius: 8px; background: #0b0e15; border: 1px solid var(--border); }
    .claim-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 6px; }
    .claim-cmd { display: block; font-size: 0.8rem; color: var(--accent); white-space: pre-wrap; word-break: break-all; }
    .fix-inline { margin-top: 12px; padding-top: 10px; border-top: 1px solid rgba(35, 41, 56, 0.7); font-size: 0.88rem; color: #dce4f2; }
    .copy-btn { background: #1c263b; color: var(--text); border: 1px solid #2f3e5c; border-radius: 7px; padding: 4px 11px; font-size: 0.76rem; font-weight: 600; cursor: pointer; font-family: inherit; }
    .copy-btn:hover { border-color: rgba(110, 231, 183, 0.55); }
    .pager { margin: 14px 0 4px; display: flex; gap: 6px; align-items: center; justify-content: center; flex-wrap: wrap; }
    .page-btn { background: var(--card); color: var(--muted); border: 1px solid var(--border); border-radius: 8px; padding: 5px 11px; font-size: 0.8rem; font-weight: 600; cursor: pointer; font-family: inherit; }
    .page-btn:hover:not(:disabled) { color: var(--text); border-color: #344058; }
    .page-btn.active { color: var(--accent); border-color: rgba(110, 231, 183, 0.5); background: rgba(110, 231, 183, 0.1); }
    .page-btn:disabled { opacity: 0.4; cursor: default; }
    .page-info { margin-right: 6px; font-size: 0.82rem; color: var(--muted); }
    .group-box { margin-top: 12px; border: 1px solid var(--border); border-left-width: 4px; border-radius: 10px; padding: 10px 14px; background: rgba(19, 23, 34, 0.65); }
    .group-box.danger { border-left-color: var(--danger); } .group-box.warn { border-left-color: var(--warn); } .group-box.ok { border-left-color: var(--accent); }
    .group-box > summary { cursor: pointer; font-weight: 700; font-size: 0.92rem; }
    .group-body { margin-top: 12px; }
    .group-list { margin-top: 10px; }
    details { margin-top: 8px; font-size: 0.85rem; } summary { cursor: pointer; } ol { margin: 6px 0 0; padding-left: 20px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: var(--accent); overflow-wrap: anywhere; }
    footer { margin-top: 40px; border-top: 1px solid var(--border); padding-top: 16px; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>On7s Agent Inventory</h1>
      <div class="meta">Scanned ${esc(at.slice(0, 10))}</div>
    </header>

    <nav class="tabs" role="tablist" aria-label="Report views">
      <button class="tab-btn active" type="button" role="tab" data-tab="overview">Overview</button>
      <button class="tab-btn" type="button" role="tab" data-tab="agents">Agents <span class="tab-count">${agentCount}</span></button>
      <button class="tab-btn" type="button" role="tab" data-tab="issues">Issues <span class="tab-count">${findings.length}</span></button>
      <button class="tab-btn" type="button" role="tab" data-tab="changes">Changes <span class="tab-count">${events.length}</span></button>
      <button class="tab-btn" type="button" role="tab" data-tab="blind">Blind spots <span class="tab-count">${blindCount}</span></button>
      <button class="tab-btn" type="button" role="tab" data-tab="inventory">Inventory <span class="tab-count">${identities.length}</span></button>
    </nav>

    <section class="tab-panel" data-panel="overview" role="tabpanel">
      ${overviewPanel(inventory, findings, results, errors, events)}
    </section>

    <section class="tab-panel" data-panel="agents" role="tabpanel" hidden>
      ${agentsPanel(inventory, findings)}
    </section>

    <section class="tab-panel" data-panel="issues" role="tabpanel" hidden>
      ${issuesPanel(findings)}
    </section>

    <section class="tab-panel" data-panel="changes" role="tabpanel" hidden>
      ${changesPanel(events)}
    </section>

    <section class="tab-panel" data-panel="blind" role="tabpanel" hidden>
      ${blindPanel(results, errors)}
    </section>

    <section class="tab-panel" data-panel="inventory" role="tabpanel" hidden>
      <p class="panel-desc">Raw list of every key, bot, workflow, app, and repository observed across all scanned sources.</p>
      <div class="controls">
        <input id="q" type="search" placeholder="Search name, id, owner, grant..." />
        <select id="src"><option value="">All sources</option>${results
          .map((r) => `<option value="${esc(r.source)}">${esc(r.source)}</option>`)
          .join("")}</select>
      </div>
      <table>
        <thead><tr><th>Name</th><th>Source</th><th>Status</th><th>Owner</th><th>Grants</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div id="inv-pager" class="pager" hidden></div>
    </section>

    <footer class="meta">
      Generated locally by On7s. Found a false positive, missed agent, or have feedback? Email <a href="mailto:tech@on7s.com" style="color: var(--accent);">tech@on7s.com</a>.
    </footer>
  </main>
  <script>
    const DATA = ${payload};
    const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

    // Tab switching with URL hash persistence
    const VALID_TABS = new Set(["overview", "agents", "issues", "changes", "blind", "inventory"]);
    function activateTab(name, updateHash = true) {
      if (!VALID_TABS.has(name)) name = "overview";
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b.dataset.tab === name;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".tab-panel").forEach((p) => { p.hidden = p.dataset.panel !== name; });
      if (updateHash && history.replaceState) history.replaceState(null, "", "#" + name);
      window.scrollTo({ top: 0 });
    }
    document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => btn.addEventListener("click", () => activateTab(btn.dataset.tab)));
    document.querySelectorAll("[data-goto]").forEach((btn) => btn.addEventListener("click", () => {
      activateTab(btn.dataset.goto);
      if (btn.dataset.gotoFilter) {
        const chip = document.querySelector(\`.chip[data-filter="\${btn.dataset.gotoFilter}"]\`);
        if (chip) chip.click();
      }
    }));
    const initialTab = location.hash.slice(1);
    if (VALID_TABS.has(initialTab)) activateTab(initialTab, false);

    // Reusable numbered pager helper (shared by Agents and Inventory tabs)
    const PAGE_SIZE = ${AGENTS_PAGE_SIZE};
    function renderPager(el, total, page, onPage) {
      if (!el) return;
      const pages = Math.ceil(total / PAGE_SIZE);
      if (pages <= 1) { el.hidden = true; el.innerHTML = ""; return; }
      const cur = Math.min(Math.max(1, page), pages);
      const start = (cur - 1) * PAGE_SIZE + 1;
      const end = Math.min(cur * PAGE_SIZE, total);
      const nums = [];
      for (let i = 1; i <= pages; i++) {
        if (i === 1 || i === pages || Math.abs(i - cur) <= 1) nums.push(i);
        else if (nums[nums.length - 1] !== "...") nums.push("...");
      }
      el.innerHTML =
        '<span class="page-info">Showing ' + start + '–' + end + ' of ' + total + '</span>' +
        '<button class="page-btn" type="button" data-page="' + (cur - 1) + '"' + (cur === 1 ? " disabled" : "") + '>&lsaquo; Prev</button>' +
        nums.map((n) => n === "..."
          ? '<span class="meta">&hellip;</span>'
          : '<button class="page-btn' + (n === cur ? " active" : "") + '" type="button" data-page="' + n + '">' + n + '</button>'
        ).join("") +
        '<button class="page-btn" type="button" data-page="' + (cur + 1) + '"' + (cur === pages ? " disabled" : "") + '>Next &rsaquo;</button>';
      el.hidden = false;
      el.querySelectorAll(".page-btn[data-page]").forEach((b) => {
        b.addEventListener("click", () => {
          const p = Number(b.dataset.page);
          if (p >= 1 && p <= pages) onPage(p);
        });
      });
    }

    // Inventory table search + numbered pagination
    const q = document.getElementById("q");
    const src = document.getElementById("src");
    const tbody = document.getElementById("rows");
    const invPager = document.getElementById("inv-pager");
    let invPage = 1;
    function render(resetPage = true) {
      if (resetPage) invPage = 1;
      const term = q.value.toLowerCase();
      const s = src.value;
      const filtered = DATA.rows.filter((r) => (!s || r.source === s) && (!term || JSON.stringify(r).toLowerCase().includes(term)));
      const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
      if (invPage > pages) invPage = pages;
      const slice = filtered.slice((invPage - 1) * PAGE_SIZE, invPage * PAGE_SIZE);
      tbody.innerHTML = slice.map((r) => \`<tr>
        <td><strong>\${esc(r.name)}</strong><br/><code>\${esc(r.id)}</code></td>
        <td>\${esc(r.source)}</td>
        <td><span class="pill \${r.status === "active" ? "ok" : "warn"}">\${esc(r.status)}</span></td>
        <td>\${r.owner ? esc(r.owner) : '<span class="pill danger">unclaimed</span>'}</td>
        <td>\${esc(r.grants)}</td>
      </tr>\`).join("") || '<tr><td colspan="5">No matching identities.</td></tr>';
      renderPager(invPager, filtered.length, invPage, (p) => { invPage = p; render(false); });
    }
    q.addEventListener("input", () => render(true));
    src.addEventListener("change", () => render(true));
    render(true);

    // Agent filter chips + live search + numbered pagination
    const agentQ = document.getElementById("agent-q");
    const agentEmpty = document.getElementById("agent-empty");
    const agentPager = document.getElementById("agent-pager");
    const lowGroup = document.getElementById("low-agents");
    let activeRisk = "all";
    let currentPage = 1;
    function filterAgents(resetPage = true) {
      if (resetPage) currentPage = 1;
      const term = (agentQ?.value || "").toLowerCase();
      const mainCards = document.querySelectorAll("#agent-cards .agent[data-risk]");
      const lowCards = document.querySelectorAll("#low-agents .agent[data-risk]");
      const matched = [];
      mainCards.forEach((c) => {
        const risk = c.dataset.risk;
        const ok = (activeRisk === "all" || risk === activeRisk) && (!term || (c.dataset.search || "").includes(term));
        if (ok) matched.push(c); else c.hidden = true;
      });
      const pages = Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
      if (currentPage > pages) currentPage = pages;
      const lo = (currentPage - 1) * PAGE_SIZE;
      const hi = currentPage * PAGE_SIZE;
      matched.forEach((c, idx) => { c.hidden = idx < lo || idx >= hi; });
      let lowShown = 0;
      lowCards.forEach((c) => {
        const match = (activeRisk === "all" || activeRisk === "low") && (!term || (c.dataset.search || "").includes(term));
        c.hidden = !match;
        if (match) lowShown++;
      });
      if (lowGroup) {
        lowGroup.hidden = lowShown === 0;
        if (activeRisk === "low" || (term && lowShown > 0)) lowGroup.open = true;
      }
      renderPager(agentPager, matched.length, currentPage, (p) => { currentPage = p; filterAgents(false); });
      if (agentEmpty) agentEmpty.hidden = (matched.length + lowShown) > 0;
    }
    if (agentQ) agentQ.addEventListener("input", () => filterAgents(true));
    document.querySelectorAll(".chip[data-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".chip[data-filter]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeRisk = btn.dataset.filter;
        filterAgents(true);
      });
    });
    filterAgents(true);

    // Generic list pagination for Issues groups, Changes, and Blind spots
    document.querySelectorAll("ul[data-paginate]").forEach((ul) => {
      const items = [...ul.children];
      if (items.length <= PAGE_SIZE) return;
      const pager = document.createElement("div");
      pager.className = "pager";
      ul.insertAdjacentElement("afterend", pager);
      let page = 1;
      function draw() {
        const lo = (page - 1) * PAGE_SIZE;
        const hi = page * PAGE_SIZE;
        items.forEach((li, i) => { li.hidden = i < lo || i >= hi; });
        renderPager(pager, items.length, page, (p) => { page = p; draw(); });
      }
      draw();
    });

    // Copy buttons for claim commands
    document.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copy);
          btn.textContent = "Copied";
          setTimeout(() => { btn.textContent = "Copy claim command"; }, 1200);
        } catch {
          btn.textContent = "Select text";
          setTimeout(() => { btn.textContent = "Copy claim command"; }, 1200);
        }
      });
    });
  </script>
</body>
</html>
`;
}
