// What a person can do about each type of finding. On7s only describes the steps: it never
// changes anything at a provider. The next scan shows whether the problem is gone.

const DECLARE = "Record what you decided in the agent's declaration";

const FIXES = {
  untrusted_input_with_write: ["Stop outsiders from starting a powerful agent", [
    "Decide who should be able to start this workflow, and limit it with an `if:` condition or a protected environment",
    "Reduce the job's `permissions:` to what it needs, read-only if possible",
    "Remove secrets the job does not need, or move the steps that use them to a separate job without the agent",
  ]],
  outside_text_with_write: ["Keep outsiders' text away from a powerful agent", [
    "Check whether the agent needs to read text written by outsiders; if not, remove that step or input",
    "Reduce the job's `permissions:` and secrets to what it needs",
    "Require a person to approve what the agent wants to change",
  ]],
  powerful_agent_open_to_anyone: ["Stop outsiders from starting a powerful agent", [
    "Decide who should be able to start this agent, and require a login or limit it to those people",
    "Remove the access to change things that it does not need",
    "Require a person to approve what the agent wants to change",
  ]],
  powerful_agent_reads_outside_text: ["Keep outsiders' text away from a powerful agent", [
    "Check whether the agent needs to read text written by outsiders; if not, remove that input",
    "Remove the access to change things that it does not need",
    "Require a person to approve what the agent wants to change",
  ]],
  private_data_open_to_outsiders: ["Keep private data away from outsiders", [
    "Check whether the agent needs this data; if not, remove its access",
    "If it does, limit who can start it, and keep text written by outsiders out of it",
    "Limit where it can send its answers, so that private data can't leave with them",
  ]],
  tools_open_to_anyone: ["Require a login for the tools", [
    "Decide which agents and people should use this gateway",
    "Turn on a login for it at the provider, and check that those agents still work",
    "Remove tools that nobody needs",
  ]],
  permission_checks_off: ["Turn permission checks back on", [
    "In `.claude/settings.json`, remove `bypassPermissions` from `defaultMode`",
    "Add `allow` rules for only the commands the agent needs",
  ]],
  scope_exceeded: ["Bring access back to what was intended", [
    "Check with the agent's owner whether it needs this access",
    "If not, remove the access at the provider",
    `If it does: ${DECLARE.toLowerCase()}`,
  ]],
  org_wide_scope: ["Limit the key to one workspace", [
    "Create a new key in the workspace that needs it",
    "Replace the old key wherever it is used",
    "Check that the old key is no longer used, then disable it",
  ]],
  creator_not_in_org: ["Give the key a new owner", [
    "Find out what uses this key, and name an owner",
    "Create a replacement key under a current member or a service account",
    "Replace the old key wherever it is used, then disable it",
  ]],
  slack_bot_admin: ["Remove the bot's admin role", [
    "Check with the bot's owner what it needs the role for",
    "In Slack's admin settings, change its role to a normal member or bot",
  ]],
  slack_broad_scopes: ["Reduce the Slack app's scopes", [
    "Check with the app's owner which scopes it uses",
    "Remove the others in the app's settings, and reinstall it",
  ]],
  token_permissions_not_declared: ["Declare the workflow's permissions", [
    "Add a `permissions:` block to the workflow or job with only what it needs, for example `contents: read`",
    "Run the workflow once and check that it still works",
  ]],
  undeclared_identity: ["Name an owner", [
    "Find out who uses this and what for",
    "Claim it with an owner and a purpose, or remove it at the provider if nobody needs it",
  ]],
  no_known_creator: ["Find out who made the key", [
    "Ask the likely teams, and check where the key is used",
    "Claim it with an owner, or replace it with a new key and disable this one",
  ]],
  service_account_key: ["Check the service account's key", [
    "Confirm which system uses it, and name an owner",
    "Limit the service account to the project it needs",
  ]],
  unreadable_config: ["Repair the configuration file", ["Correct the JSON in the file named in the finding, and commit it"]],
  unused: ["Remove what is not used", [
    "Ask the owner whether it is still needed",
    "Disable it at the provider, and wait a few days for anything to break",
    "Delete it",
  ]],
  incomplete_declaration: ["Complete the declaration", ["Add the missing owner or purpose"]],
  stale_declaration: ["Update the declaration", ["Check whether the identity was removed on purpose, then take it out of the declaration"]],
  unexpected_start: ["Look into how the agent was started", [
    "Open the workflow's run history and look at the runs started this way",
    "If they were not intended, remove the trigger from the workflow",
    `If they were: ${DECLARE.toLowerCase()}`,
  ]],
  unexpected_model: ["Look into the model that was used", [
    "Ask the owner whether the change of model was intended",
    `If not, find what else uses the key and give it its own. If it was: ${DECLARE.toLowerCase()}`,
  ]],
  unexpected_volume: ["Look into the number of runs", [
    "Open the workflow's run history for that day and look for a loop or misuse",
    "Limit the workflow with a `concurrency:` group or a narrower trigger",
  ]],
};

export function fixFor(type) {
  const [title, steps] = Object.hasOwn(FIXES, type) ? FIXES[type] : ["Look into this", ["Decide with the owner what should change, and change it"]];
  return { title, steps: [...steps] };
}
