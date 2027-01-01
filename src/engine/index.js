// The shared engine: every rule about what changed, what is an agent and what is risky.
// Pure functions with no file, network or package dependencies, so the web app can use
// the same code as the CLI. Keep it that way.
export { agentLine, classify } from "./agents.js";
export { checkBehaviour, isStartName } from "./behaviour.js";
export { isUnseen } from "./coverage.js";
export { suggestClaims } from "./declared.js";
export { FINDING_TYPES, findingKey, SEVERITY_RANK } from "./diff.js";
export { evaluateOrg, evaluateSource } from "./evaluate.js";
export { agentFromFacts, missingFacts, REACH_WORDS, START_WORDS } from "./facts.js";
export { fixFor } from "./fixes.js";
export { agentFromParts, gatewayFromParts, joinParts, mostOpen, packReach } from "./parts.js";
export { agentFixes, agentPath, posture } from "./posture.js";
export { redactKnownTokens } from "./redact.js";
export { RISKS } from "./risk.js";
