# On7s CLI

### Read-only inventory, ownership, risk, and drift detection for your AI agents.

[![npm version](https://img.shields.io/npm/v/@on7s/cli)](https://www.npmjs.com/package/@on7s/cli)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)
[![Website](https://img.shields.io/badge/website-on7s.com-111111.svg)](https://on7s.com)

On7s scans GitHub, Anthropic, OpenAI, Slack, n8n, and AWS to map your AI agents, who can trigger them, what they can reach, and what changed since the last run. No database or hosted service required.

**Learn more at [on7s.com →](https://on7s.com)**

- **Read-only:** never modifies anything at any provider.
- **Local-first:** nothing leaves your machine unless you pass `--upload` or `--webhook`.
- **No secret collection:** never collects API-key values, key hints, or MCP environment values.

> **Early release:** validated against mock provider APIs and public GitHub orgs, not yet proven in a production company environment. Review initial **n8n** and **AWS** results carefully—those collectors have only been tested against mock services.

## Quick start (5 minutes)

Requires Node.js 20 or newer. The only runtime dependency is [`yaml`](https://github.com/eemeli/yaml).

For a GitHub-only scan, create a **read-only** fine-grained token (*Settings → Developer settings → Fine-grained tokens*, resource owner = your org, **Contents: Read-only** and **Actions: Read-only**, 7-day expiry):

```bash
GITHUB_TOKEN=<token> ON7S_GITHUB_OWNER=<your-org> npx @on7s/cli scan on7s-registry
open on7s-registry/report.html   # macOS; or open the file in your browser
```

Or run from a local clone:

```bash
npm ci
GITHUB_TOKEN=<token> ON7S_GITHUB_OWNER=<your-org> node src/cli.js scan registry
```

Each run records a baseline (or diff against the previous scan) and writes:

- `report.html` — governance scorecard (ownership coverage, critical/high paths, orphaned access, blind spots) and one card per agent with fix steps
- `report.md` — the same as text: agents, changes, findings, and blind spots
- `snapshots/<source>.json` — current observed state, ordered for stable diffs
- `events.jsonl` — append-only history of changes
- `scans.json` — when each source was last scanned

Keep the registry folder in a **private** repository—it can hold key names, repository names, and member emails.

## What it sees

| Source | Collected information | Required access |
| --- | --- | --- |
| GitHub | App installations, workflows that use AI, repository agent configuration, and repos whose dependencies include AI or agent SDKs | Fine-grained token with Contents & Actions read-only (org app installations also need Administration read-only) |
| Anthropic | API keys, workspaces, members, and 30-day API-key usage by model | Admin API key (`sk-ant-admin...`) |
| OpenAI | Organization projects, project API keys, owners/service accounts, and inactivity | Organization Admin API key (`OPENAI_ADMIN_KEY`) |
| Slack | Workspace bot users, admin roles, and (with Enterprise Grid scopes) approved app OAuth scopes | Slack token with `users:read` (optional `admin.apps:read`) |
| n8n | Workflows where a model can use tools: triggers, credential names, and what the tools can do | API key with `workflow:list`, made by the n8n owner or an admin |
| AWS | Agents and gateways on Bedrock AgentCore: who can start them, their role, and what it allows | Access key with the AWS managed policy `SecurityAudit` |

It flags unused keys, unknown creators, organization-wide Anthropic scope, undeclared token permissions, agents that outsiders can start or influence and that can change code or use a secret, Slack bots with admin or broad scopes, and Claude permission checks disabled in a repository.

Set only the variables for the sources you want to scan:

```bash
# GitHub
GITHUB_TOKEN=... ON7S_GITHUB_OWNER=your-org node src/cli.js scan registry

# Anthropic
ANTHROPIC_ADMIN_KEY=... node src/cli.js scan registry

# OpenAI
OPENAI_ADMIN_KEY=... node src/cli.js scan registry

# Slack
SLACK_TOKEN=... node src/cli.js scan registry

# n8n
N8N_URL=https://n8n.example.com N8N_API_KEY=... node src/cli.js scan registry

# AWS (add AWS_SESSION_TOKEN for temporary keys)
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... ON7S_AWS_REGIONS=us-east-1,eu-west-1 node src/cli.js scan registry
```

- **n8n:** a model without tools does not count as an agent. Steps On7s doesn't recognize count as unknown. Before n8n 2.14, a key on a plan other than Enterprise can do everything; keep it especially safe.
- **AWS:** one account at a time, and only the regions you name. Reach is what the role's `Allow` rules say; `Deny` rules, conditions, and boundaries can make real reach smaller. Agents on Lambda, ECS, EC2, or older Bedrock Agents are not seen. If one policy can't be read, On7s keeps what it knew and marks the rest unknown.

## GitHub Action

[`action.yml`](action.yml) runs the scan as a composite GitHub Action, posts a collapsible summary to `$GITHUB_STEP_SUMMARY`, and sets outputs `changed`, `events-count`, `findings-count`, and `incomplete`. Call it from a **private** repository with provider keys stored as secrets:

```yaml
name: On7s agent scan
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: On7s-com/on7s-cli@v0.1.2   # pin to the latest tag
        with:
          registry-dir: registry
          github-token: ${{ secrets.ON7S_GITHUB_TOKEN }}
          github-owner: ${{ github.repository_owner }}
          anthropic-admin-key: ${{ secrets.ANTHROPIC_ADMIN_KEY }}
          openai-admin-key: ${{ secrets.OPENAI_ADMIN_KEY }}
          slack-token: ${{ secrets.SLACK_TOKEN }}
          webhook-url: ${{ secrets.ON7S_WEBHOOK_URL }}
          fail-on-findings: "false"
          fail-on-changes: "false"
```

## How it classifies agents & risk

An agent is software where a model chooses actions, using credentials, on some trigger. A key alone is not one.

| Level | Meaning |
| --- | --- |
| Confirmed agent | Claimed in `agents.json` with an owner and a purpose |
| Likely agent | An agent from n8n, AWS, or a source file, or a workflow job that gives a task to an agent such as Claude Code, Codex, Gemini CLI, Aider, or Goose (only naming, installing, or testing the tool does not count) |
| AI credential | Gives access to a model; no agent seen using it |
| Related | May belong to an agent, or calls a model without letting it choose actions |
| No sign of AI | Kept in snapshots and counted in the report; not asked for an owner |

| Risk | Rule |
| --- | --- |
| critical | Anyone outside can start it, and it can change code or use a non-model secret |
| high | Only insiders or a timer can start it, but outsiders' text can reach it, and it can change code or use a non-model secret. Also: outsiders can start or influence it, and it can read data known to be private |
| medium | It can write something or use a non-model secret, but not in the ways above |
| low | It can only read, and everything about it that matters is known |
| unknown | A fact that matters is missing. The report names it |

Undeclared token permissions count as possibly write, and `id-token: write` counts as a secret (except when a job uses it only to log in to Claude, which is still noted because On7s cannot verify whether other services accept that token). An agent confirmed from keys or bots alone has risk `unknown`.

```bash
node src/cli.js agents registry   # add --format json for full detail
```

## Declare ownership (`agents.json`)

```bash
# Bootstrap registry/agents.json
node src/cli.js init registry

# List observed identities and ownership status
node src/cli.js list registry

# Claim one or more identities under a logical agent
node src/cli.js claim registry \
  --id pr-reviewer \
  --owner ada@example.org \
  --purpose "Reviews pull requests" \
  --grants "workspace:bots" \
  --identity "anthropic:api_key:apikey_reviewer"

# Interactive onboarding for unclaimed identities
node src/cli.js claim registry --interactive

# Suggest cross-source links (name, creator, creation time, secret name)
node src/cli.js suggest registry
```

`suggest` groups unclaimed identities that look like the same agent with a confidence (`high`, `medium`, `low`) and prints a `claim` command for each group. A person confirms each link; On7s never merges identities on its own.

When `registry/agents.json` exists, `scan` flags unclaimed active identities (`undeclared_identity`), grants exceeding `intended_grants` (`scope_exceeded`), and stale or incomplete declarations. Leave `intended_grants` out and grants are not checked; an empty list means none are intended.

To check how an agent should behave, add `expected` in `agents.json` (or pass `--expect-started-by`, `--expect-models`, and `--max-runs-per-day` to `claim`):

```json
"expected": { "started_by": ["issue_comment"], "models": ["claude-sonnet-5-6"], "max_runs_per_day": 20 }
```

`scan` then reports `unexpected_start`, `unexpected_model`, and `unexpected_volume`. For run counts, set `ON7S_GITHUB_RUNS=true` (one extra request per agent workflow, reading up to the latest 100 runs in the last 30 days).

## `scan` options & exit codes

| Option | Effect |
| --- | --- |
| `--format json` | Print the result as JSON |
| `--fail-on-findings` | Exit with `1` if there is any finding |
| `--fail-on-changes` | Exit with `1` if anything changed (a first scan does not count) |
| `--fail-on-severity <level>` | Exit with `1` for a finding at this level or above: `low`, `medium`, `high`, `critical` |
| `--webhook <url>` | Send a summary to a Slack-compatible webhook on changes, source errors, or high/critical findings (`ON7S_WEBHOOK_URL` does the same) |
| `--notify-always` | Send that summary after every scan |
| `--upload` | Send the scan to an On7s control plane (or compatible ingest endpoint). Needs `ON7S_INGEST_URL` (or `--ingest-url <url>`) and `ON7S_INGEST_TOKEN` |

Exit codes: `0` complete scan · `1` a `--fail-on-*` rule matched or the scan failed · `3` partial scan (at least one source failed; the others were written, and the failed source keeps its previous snapshot).

## Advanced & reference

<details>
<summary><strong>Add agents On7s can't see (YAML list)</strong></summary>

For in-house agents or ones a scan missed, write a file in `registry/sources/`, e.g. `registry/sources/in_house.yaml` (file name = source name: lowercase letters, numbers, and `_`). No provider key is needed.

```yaml
type: list
as_of: 2027-01-01            # when this list was true
agents:
  - id: invoice-helper       # must stay the same between scans
    name: Invoice helper
    owner: finance-tools
    purpose: Reads invoices and prepares payments
    active: true
    started_by: schedule     # anyone, company, chosen_people, schedule or unknown
    outside_text: true       # can text written by outsiders reach it?
    credentials: [erp-service-account]   # names only, never the key itself
    reach:
      - { what: ERP payments, can: change }   # read, change or unknown
      - { what: supplier contracts, can: read, private: true }
    last_active: 2027-01-01
```

Only `id` is required. Check it without saving or sending anything:

```bash
node src/cli.js source test in_house registry
```

- What you leave out counts as unknown, never as safe. `reach: []` means "nothing"; omitting `reach` means "not known".
- An agent that can read `private: true` data is `high` when anyone can start it or outsiders' text can reach it, even if it can't change anything.
- An agent with an owner and a purpose counts as confirmed. If `agents.json` also names it, `agents.json` wins.
- Mistakes or sudden empty lists are reported, keeping the last known state. To remove a source, set `agents: []` and `empty: true`, scan once, then delete the file.
- Lists older than 30 days are flagged—update `as_of` when you re-check them.

</details>

<details>
<summary><strong>Connect a custom API service (YAML)</strong></summary>

If a service has a simple GET API that lists agents, describe it in `registry/sources/helpdesk.yaml`—no code needed:

```yaml
type: api
key_header: X-API-Key        # or: Authorization, together with key_prefix: Bearer
list: /v1/bots               # the page that lists the agents
items: data                  # where the list is in the answer; omit if the answer is the list
next_page: { from: next_cursor, as: cursor }   # omit `as` if the field holds a URL
fields:                      # On7s's fact: the service's field
  id: id
  name: title
  owner: created_by.email
  active: enabled
  started_by:
    from: visibility
    values: { public: anyone, team: company, private: chosen_people }
  credentials: { each: connections, name: label }   # names only
  reach:
    each: tools
    what: name
    can: { from: access, values: { r: read, rw: change } }
    private: confidential
cannot_see:                  # required: what this file can't show
  - what each bot did
```

Set the address and read-only key in the environment (named after the file), then test:

```bash
export ON7S_HELPDESK_URL=https://helpdesk.example.com
export ON7S_HELPDESK_KEY=...
node src/cli.js source test helpdesk registry
```

- **Review third-party files before running them.** A file can't choose where the key goes or modify anything, but it does choose which path is read and which fields are kept.
- Unmapped enum values count as unknown and are reported.
- Failed pages or truncated results mark the source as not scanned and keep the previous snapshot.
- Limits: 100 pages, 5,000 agents, 5 MB/page, 20 MB total, 2 minutes.
- Not supported: page numbers/offsets, browser logins, GraphQL, or non-GET requests.
- Fields that look like keys, passwords, or webhook URLs are refused.
- In the GitHub Action, pass both variables via `env:` on the step.

</details>

<details>
<summary><strong>What is stored and sent</strong></summary>

Results stay on your machine unless you pass `--webhook` (sends a summary) or `--upload` (sends what was observed and what `agents.json` declares). There is no default upload address. Both URLs must use `https://` (except on localhost).

When a token can no longer read something it could read before, On7s keeps the last known state and notes the blind spot instead of reporting a removal. A GitHub repository that disappears from the listing is reported as removed with a reason, because GitHub does not say whether it was deleted or access was lost.

Keep `registry/` in a **private** repository. It may include key names, workspace names, member email addresses, and for n8n and AWS the names of workflows, tools, roles, and settings. On7s never collects API-key values, key hints, or MCP environment values. From MCP arguments it keeps only the package or URL being run. Credentials found in names, URLs, and Claude permission rules are replaced with `[redacted]`—treat this pattern-based check as a safety net rather than a guarantee.

</details>

<details>
<summary><strong>Current limits</strong></summary>

- In-code AI is found from dependency files only (`package.json`, `pyproject.toml`, `requirements*.txt`; examples, demos, tests, and docs folders are skipped). A repo with an agent framework is a likely agent whose reach is unknown until its owner says; a repo with only a model SDK or MCP library is listed as related. It cannot tell a published library from a running service. Suggested owners come from `CODEOWNERS`, or else the top recent committers.
- On GitHub, agents are found in workflows only. An agent started inside a script or by an unknown tool is not found.
- Archived repositories and forks are skipped, and only the default branch is read. The report lists which repositories were skipped.
- For a personal GitHub account, private repositories are scanned only with a token belonging to that account.
- Actions stored in the same repository are read. Actions stored in other repositories are not opened, so an agent inside one is found only if On7s knows the action.
- Shared workflows are not opened. An agent in one is recognized by the workflow's name, and who can start it is reported as unknown.
- On7s infers who can start a job from its triggers, `if:` condition, and known actions' write-access checks. It does not see approval rules, checks in earlier jobs, or checks inside scripts, so it can rate a protected job too high.
- Reach reflects what a job's token and secrets allow, not what it actually did. Tool limits are not taken into account. A secret used by any step counts for the whole job.
- For jobs outsiders cannot start, outsiders' text is noticed when a script fetches issue text with `gh`/`github-script`, or when an input name suggests a PR/issue number (such as `pr_number`). Anything else the agent looks up itself is not noticed.
- Organization fine-grained personal access tokens can be listed only by a GitHub App.
- Anthropic usage uses the legacy messages-usage endpoint until the replacement analytics endpoint is suitable.

</details>

## Contributing

Bug reports, false-positive fixes, new collectors, and doc improvements are welcome—open an [issue](https://github.com/On7s-com/on7s-cli/issues) or submit a pull request. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for guidelines. Contributions are licensed under Apache-2.0.

## License

Licensed under the [Apache License 2.0](LICENSE).

## Feedback & security

Website: [on7s.com](https://on7s.com) · Feedback & bugs: `tech@on7s.com` · Private security reports: see [`SECURITY.md`](SECURITY.md).
