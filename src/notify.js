import { post } from "./http.js";

// Sends concise drift & high-severity finding alerts to a Slack-compatible HTTP webhook.

// Names come from providers. In Slack, < > would let one disguise a link or alert a channel.
const safe = (s) => String(s).replace(/\s+/g, " ").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export function formatWebhookPayload({ at, events = [], findings = [], errors = [] }) {
  const drift = events.filter((e) => e.type !== "baseline");
  const urgent = findings.filter((f) => f.severity === "critical" || f.severity === "high");

  const lines = [`*On7s agent scan* (${at.slice(0, 10)})`];
  lines.push(`• *Changes:* ${drift.length}   • *High/Critical findings:* ${urgent.length} (total ${findings.length})`);

  for (const e of errors) lines.push(`• :warning: *${safe(e.source)}* was not scanned: ${safe(e.message)}`);

  for (const e of drift.slice(0, 8)) {
    lines.push(`• \`${e.type}\` *${safe(e.name)}* (${safe(e.identity)})`);
  }
  if (drift.length > 8) lines.push(`• …and ${drift.length - 8} more changes`);

  for (const f of urgent.slice(0, 8)) {
    lines.push(`• [${f.severity}] \`${f.type}\` *${safe(f.name)}*: ${safe(f.detail)}`);
  }
  if (urgent.length > 8) lines.push(`• …and ${urgent.length - 8} more high/critical findings`);

  return { text: lines.join("\n") };
}

export function shouldNotify({ events = [], findings = [], errors = [], always = false }) {
  if (always || errors.length) return true;
  if (events.some((e) => e.type !== "baseline")) return true;
  return findings.some((f) => f.severity === "critical" || f.severity === "high");
}

export async function sendWebhook(webhookUrl, payload, { fetchImpl } = {}) {
  if (!webhookUrl) throw new Error("Webhook URL is required");
  const res = await post(webhookUrl, { "content-type": "application/json" }, JSON.stringify(payload), { fetchImpl, what: "the webhook address" });
  if (!res.ok) {
    throw new Error(`Webhook POST failed with status ${res.status}`);
  }
  return { ok: true, status: res.status };
}
