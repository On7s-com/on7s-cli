import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { post } from "./http.js";

async function readCliVersion() {
  try {
    const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
    return pkg.version || "1.0.0";
  } catch {
    return "1.0.0";
  }
}

/**
 * Build the POST /api/v1/ingest payload from a completed scan. The server works out findings
 * and agents itself, so only what was observed and declared is sent. Member and workspace
 * lists stay here; of the context, only the notes about blind spots go along.
 */
export async function buildIngestPayload({ at, results, coverageBySource = new Map(), errors = [], events, agentsDoc, cliVersion } = {}) {
  return {
    schema_version: 1,
    scanned_at: at,
    cli_version: cliVersion ?? (await readCliVersion()),
    sources: results.map((r) => ({
      source: r.source,
      context: { notes: r.context?.notes ?? [] },
      coverage: coverageBySource.get(r.source) ?? { unseen: [] },
      identities: r.identities,
    })),
    errors,
    events,
    // null means there is no agents.json, which is not the same as an empty one.
    declared_agents: agentsDoc?.agents ?? null,
  };
}

/**
 * Upload a scan payload to the on7s control plane.
 * Never echoes the ingest token in error messages.
 */
export async function uploadIngest({ ingestUrl, token, payload, fetchImpl } = {}) {
  if (!token) {
    throw new Error("Missing ingest token. Set ON7S_INGEST_TOKEN before using --upload.");
  }
  // No default address: a scan must only go where the user says.
  if (!ingestUrl) {
    throw new Error("Missing upload address. Set ON7S_INGEST_URL or --ingest-url before using --upload.");
  }
  const body = JSON.stringify(payload);
  const idempotencyKey = createHash("sha256").update(body).digest("hex");

  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "Idempotency-Key": idempotencyKey };
  const res = await post(ingestUrl, headers, body, { fetchImpl, what: "the upload address" });

  if (!res.ok) {
    const text = await res.text().catch(() => "");
    const said = text.includes(token.trim()) ? "(its answer repeats the token, so it is not shown)" : text.slice(0, 300);
    throw new Error(`POST ${new URL(ingestUrl).pathname} failed: ${res.status} ${said}`);
  }

  // Its own error would quote the answer.
  return res.json().catch(() => {
    throw new Error("the upload address answered with something that is not JSON; check that it is On7s's");
  });
}
