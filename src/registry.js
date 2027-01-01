// Declared-agent registry (agents.json): maps human-confirmed owners, purpose,
// autonomy level, and intended grants to observed identities.
//
// Only reads and writes the file. Comparing it with what was observed is in
// engine/declared.js.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

const AGENTS_FILE = "agents.json";

export async function loadAgents(dir) {
  try {
    const raw = await readFile(join(dir, AGENTS_FILE), "utf8");
    const parsed = JSON.parse(raw);
    return { agents: Array.isArray(parsed.agents) ? parsed.agents : [] };
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

export async function saveAgents(dir, doc) {
  await mkdir(dir, { recursive: true });
  const sorted = [...(doc.agents ?? [])].sort((a, b) => a.id.localeCompare(b.id));
  await writeFile(join(dir, AGENTS_FILE), JSON.stringify({ agents: sorted }, null, 2) + "\n");
}

export async function claimAgent(dir, entry) {
  if (!entry?.id) throw new Error("Agent id is required.");
  const doc = (await loadAgents(dir)) ?? { agents: [] };
  const idx = doc.agents.findIndex((a) => a.id === entry.id);
  const existing = idx >= 0 ? doc.agents[idx] : {};

  const identities = Array.from(
    new Set([...(existing.identities ?? []), ...(entry.identities ?? [])]),
  ).sort();

  const updated = {
    id: entry.id,
    name: entry.name ?? existing.name ?? entry.id,
    owner: entry.owner ?? existing.owner ?? null,
    purpose: entry.purpose ?? existing.purpose ?? null,
    autonomy: entry.autonomy ?? existing.autonomy ?? "advisory",
    ...(entry.intended_grants !== undefined || existing.intended_grants !== undefined
      ? { intended_grants: [...(entry.intended_grants ?? existing.intended_grants)].sort() }
      : {}),
    ...(entry.expected || existing.expected ? { expected: { ...existing.expected, ...entry.expected } } : {}),
    identities,
  };

  if (idx >= 0) doc.agents[idx] = updated;
  else doc.agents.push(updated);

  await saveAgents(dir, doc);
  return updated;
}
