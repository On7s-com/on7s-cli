// AWS collector: agents on Amazon Bedrock AgentCore, who can start them, the role they run as
// and what that role allows. Read-only: List and Get requests to AgentCore and IAM.
// The AWS managed policy SecurityAudit is enough.
//
// The reach comes from the role's Allow rules. What limits a role further (Deny rules,
// conditions, boundaries, organization policies) is not worked out, so the real reach can be
// smaller but not larger. That is said in the notes.

import { signAws } from "../aws-sign.js";
import { agentFromParts, gatewayFromParts, joinParts, mostOpen, packReach } from "../engine/index.js";
import { getText, newBudget } from "../http.js";
import { idPart, isMap, plain } from "../source-check.js";

const MAX_PAGES = 200;
const MAX_BYTES = 10_000_000;
export const LIMITS = { ms: 900_000, bytes: 500_000_000 };
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const denied = (err) => err.status === 401 || err.status === 403;

export function awsRegions(text) {
  const regions = [...new Set(text.split(",").map((r) => r.trim()).filter(Boolean))].sort();
  if (!regions.length || regions.some((r) => !REGION.test(r))) throw new Error("ON7S_AWS_REGIONS must be a list such as us-east-1,eu-west-1");
  return regions;
}

// IAM is one service for all regions, with its own address in separate parts of AWS.
function iamHome(region) {
  if (region.startsWith("cn-")) return { url: "https://iam.cn-north-1.amazonaws.com.cn/", region: "cn-north-1" };
  if (region.startsWith("us-gov-")) return { url: "https://iam.us-gov.amazonaws.com/", region: "us-gov-west-1" };
  return { url: "https://iam.amazonaws.com/", region: "us-east-1" };
}
const agentCoreUrl = (region) => `https://bedrock-agentcore-control.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}`;

// ---- Requests ----

function client({ accessKeyId, secretAccessKey, sessionToken, fetchImpl, clock, limits }) {
  const budget = newBudget(limits);
  return async (service, region, url, method = "GET") => {
    const headers = signAws({ method, url, service, region, accessKeyId, secretAccessKey, sessionToken, now: clock() });
    // quiet: AWS explains a wrong signature by repeating the request, session token included.
    return (await getText(url, headers, { method, fetchImpl, quiet: true, budget, maxBytes: MAX_BYTES })).text;
  };
}

// JSON.parse quotes what it can't read, and an answer can hold secrets.
function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("an answer that is not JSON");
  }
}

async function everyPage(ask) {
  const found = [];
  const seen = new Set();
  let token = "";
  do {
    if (seen.has(token) || seen.size >= MAX_PAGES) throw new Error("a list from AWS does not end");
    seen.add(token);
    const { items, next } = await ask(token);
    if (!Array.isArray(items)) throw new Error("an answer from AWS has no list");
    found.push(...items);
    token = next || "";
  } while (token);
  return found;
}

function agentCore(send, region) {
  const get = async (path, method) => parse(await send("bedrock-agentcore", region, `${agentCoreUrl(region)}${path}`, method));
  const list = (path, key, method) => everyPage(async (token) => {
    const body = await get(`${path}?maxResults=100${token ? `&nextToken=${encodeURIComponent(token)}` : ""}`, method);
    return { items: body[key], next: body.nextToken };
  });
  const e = encodeURIComponent;
  return {
    runtimes: () => list("/runtimes/", "agentRuntimes", "POST"), // AWS puts its lists of runtimes and endpoints behind a POST
    runtime: (id, version) => get(`/runtimes/${e(id)}/${version ? `?version=${e(version)}` : ""}`),
    endpoints: (id) => list(`/runtimes/${e(id)}/runtime-endpoints/`, "runtimeEndpoints", "POST"),
    gateways: () => list("/gateways/", "items"),
    gateway: (id) => get(`/gateways/${e(id)}/`),
    targets: (id) => list(`/gateways/${e(id)}/targets/`, "items"),
    target: (id, target) => get(`/gateways/${e(id)}/targets/${e(target)}/`),
    policy: (arn) => get(`/resourcepolicy/${e(arn)}`).then((r) => parse(r.policy), (err) => {
      if (err.status === 404) return null;
      throw err;
    }),
  };
}

// ---- IAM: answers are XML ----

const ENTITIES = { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" };
const texts = (xml, name) => [...xml.matchAll(new RegExp(`<${name}>([^<]*)</${name}>`, "g"))].map((m) => m[1].replace(/&(lt|gt|quot|apos|amp);/g, (_, x) => ENTITIES[x]));

function iam(send, home) {
  const ask = (Action, params) => send("iam", home.region, `${home.url}?${new URLSearchParams({ Action, Version: "2010-05-08", ...params })}`);
  const list = (action, params, tag) => everyPage(async (token) => {
    const xml = await ask(action, { ...params, ...(token ? { Marker: token } : {}) });
    if (!xml.includes(`<${action}Result>`)) throw new Error("an answer from IAM could not be read");
    const more = texts(xml, "IsTruncated")[0] === "true";
    const next = more ? texts(xml, "Marker")[0] : "";
    if (more && !next) throw new Error("a list from IAM says there is more, but not where");
    return { items: texts(xml, tag), next };
  });
  const document = (xml, tag) => {
    const [text] = texts(xml, tag);
    if (!text) throw new Error("a policy from IAM could not be read");
    return parse(decodeURIComponent(text));
  };
  const shared = new Map(); // policies used by many roles
  const managed = (PolicyArn) => {
    if (!shared.has(PolicyArn))
      shared.set(PolicyArn, ask("GetPolicy", { PolicyArn }).then((xml) => ask("GetPolicyVersion", { PolicyArn, VersionId: texts(xml, "DefaultVersionId")[0] })).then((xml) => document(xml, "Document")));
    return shared.get(PolicyArn);
  };

  // Each policy apart, so that one that can't be read doesn't make the others unknown.
  const each = async (kind, names, read) => {
    let found;
    try {
      found = await names;
    } catch {
      return [[kind, null]];
    }
    // The list itself is a part: what isn't in it is not there.
    return [[kind, []], ...await Promise.all(found.map((n) => read(n).then((policy) => [`${kind}/${plain(n)}`, policy], () => [`${kind}/${plain(n)}`, null])))];
  };

  /** Every policy of a role, as [part, policy]. The policy is null when it could not be read. */
  return async (RoleName) => (await Promise.all([
    each("inline", list("ListRolePolicies", { RoleName }, "member"), (PolicyName) => ask("GetRolePolicy", { RoleName, PolicyName }).then((xml) => document(xml, "PolicyDocument"))),
    each("attached", list("ListAttachedRolePolicies", { RoleName }, "PolicyArn"), managed),
  ])).flat();
}

// ---- What a role allows ----

const listOf = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const statements = (policy) => (isMap(policy) ? listOf(policy.Statement).filter(isMap) : []);

// Every agent needs these to run: a model, its image, and its own logs and measurements.
const BASIC = new Set([
  "ecr:batchgetimage", "ecr:getdownloadurlforlayer", "ecr:getauthorizationtoken", "logs:describelogstreams", "logs:createloggroup", "logs:describeloggroups",
  "logs:createlogstream", "logs:putlogevents", "xray:puttracesegments", "xray:puttelemetryrecords", "xray:getsamplingrules", "xray:getsamplingtargets",
  "cloudwatch:putmetricdata", "bedrock-agentcore:getworkloadaccesstoken", "bedrock-agentcore:getworkloadaccesstokenforjwt",
  "bedrock-agentcore:getworkloadaccesstokenforuserid", "bedrock:invokemodel", "bedrock:invokemodelwithresponsestream",
]);
// `bedrock:InvokeModel*` only covers more of the same.
const isBasic = (action) => BASIC.has(action) || (action.endsWith("*") && BASIC.has(action.slice(0, -1)));
// Only a name that starts with one of these can't change anything. `G*` could also match others.
const READ_ONLY = /^(get|list|describe|batchget|query|scan|search|select|view|lookup|head|decrypt$)/i;
// These hand out a password, key or login. A pattern such as Get* that covers one counts too.
const SECRETS = [
  "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory",
  "bedrock-agentcore:GetResourceApiKey", "bedrock-agentcore:GetResourceOauth2Token", "redshift:GetClusterCredentials", "redshift:GetClusterCredentialsWithIAM",
  "redshift-serverless:GetCredentials", "cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdTokenForDeveloperIdentity",
  "sts:GetSessionToken", "sts:GetWebIdentityToken", "sts:GetFederationToken", "lightsail:GetInstanceAccessDetails", "codeartifact:GetAuthorizationToken",
];
// The same, but a general pattern such as `s3:Get*` or `lambda:Get*` doesn't point to them.
const SECRETS_BY_NAME = [
  "s3:GetDataAccess", "ec2:GetPasswordData", "lightsail:GetRelationalDatabaseMasterUserPassword", "apigateway:GET",
  "lambda:GetFunction", "lambda:GetFunctionConfiguration", "cognito-idp:DescribeUserPoolClient",
];
const GENERAL = /^(get|describe|list|batchget)?\*+$/i;

// Does a pattern with * and ? cover this action? One step at a time, because a regex made from
// a pattern with many stars can take forever.
function covers(pattern, action) {
  const [p, a] = [pattern.toLowerCase(), action.toLowerCase()];
  let [i, j, star, from] = [0, 0, -1, 0];
  while (j < a.length) {
    if (p[i] === "*") [star, from] = [i++, j];
    else if (p[i] === "?" || p[i] === a[j]) [i, j] = [i + 1, j + 1];
    else if (star >= 0) [i, j] = [star + 1, ++from];
    else return false;
  }
  while (p[i] === "*") i++;
  return i === p.length;
}
const givesSecret = (action) => SECRETS.some((s) => covers(action, s)) || (!GENERAL.test(action.split(":")[1]) && SECRETS_BY_NAME.some((s) => covers(action, s)));

/** The Allow rules of a role as things it can reach, one per permission. */
export function reachOf(policies) {
  const found = new Map();
  const add = (group, what, can, more = {}) => found.set(`${group}|${what.toLowerCase()}|${can}`, { group, what: plain(what), can, ...more });
  let basic = false;
  for (const s of policies.flatMap(statements)) {
    if (s.Effect !== "Allow") continue;
    if (s.NotAction !== undefined) add("everything in AWS", `except ${listOf(s.NotAction).join(", ")}`, "change");
    for (const a of listOf(s.Action).map((x) => String(x).slice(0, 300))) {
      const [service, verb] = a.split(":");
      if (isBasic(a.toLowerCase())) basic = true;
      else if (/[*?]/.test(service) || !verb) add("everything in AWS", a, "change");
      else if (!READ_ONLY.test(verb)) add(plain(service.toLowerCase()), verb, "change");
      else if (givesSecret(a)) add(plain(service.toLowerCase()), verb, "read", { secret: true });
      else add(plain(service.toLowerCase()), verb, "read", a.toLowerCase() === "kms:decrypt" ? { private: true } : {});
    }
  }
  const reach = [...found.values()].sort((a, b) => (`${a.group} ${a.can} ${a.what}` < `${b.group} ${b.can} ${b.what}` ? -1 : 1));
  if (basic) reach.unshift({ what: "a model and its own logs", can: "read", private: false });
  return reach;
}

// ---- Who can start an agent ----

const openPrincipal = (p) => p === "*" || (isMap(p) && listOf(p.AWS).includes("*"));

// Ways in: [the end of the part's key, the part]. The policy is a request of its own.
const way = (start, how) => ({ start, how: [how] });

/** The login of the agent itself, or null when AWS permissions decide. */
function ownLogin(runtime) {
  const jwt = runtime.authorizerConfiguration?.customJWTAuthorizer;
  if (jwt) {
    let host = "another service";
    try { host = new URL(jwt.discoveryUrl).hostname; } catch { /* keep the general words */ }
    // Whether anyone can sign up there is not visible from AWS.
    return way("unknown", `anyone with a login from ${plain(host)}`);
  }
  if (runtime.authorizerConfiguration && Object.keys(runtime.authorizerConfiguration).length) return way("unknown", "a login that On7s doesn't know");
  return null;
}

// Who AWS permissions let in. A policy on the agent or gateway itself can open it to everyone.
// `policy`: null for none, undefined when it could not be read.
function policyLogin(policy) {
  if (policy === undefined) return { unread: true, what: "AWS permissions, but its own policy could not be read" };
  const open = statements(policy).filter((s) => s.Effect === "Allow" && (openPrincipal(s.Principal) || s.NotPrincipal !== undefined));
  if (open.some((s) => !s.Condition)) return way("anyone", "its policy allows everyone");
  if (open.length) return way("unknown", "its policy allows everyone who meets a condition");
  return way("chosen_people", "people and programs with AWS permission");
}

/** The ways into a gateway. */
function gatewayLogins(type, policy) {
  if (type === "NONE") return [["", way("anyone", "no login")]];
  if (type === "AWS_IAM") return [["/policy", policyLogin(policy)]];
  if (type === "AUTHENTICATE_ONLY") {
    const byPolicy = policyLogin(policy);
    return [["", way("unknown", "anyone with an AWS login")], ...(byPolicy.unread || byPolicy.start === "anyone" ? [["/policy", byPolicy]] : [])];
  }
  if (!type) return [["", { unread: true, what: "a login that could not be read" }]];
  return [["", way("unknown", type === "CUSTOM_JWT" ? "a login at another service" : "a login that On7s doesn't know")]];
}

const SECRET_NAME = /(secret|token|passw|pwd|api_?key|private_?key|credential|conn(ection)?_?str|webhook|headers$|(_|^)(key|pat|dsn|auth|jwt)$|(database|db|sql|postgres|pg|mysql|maria|mongo|redis|valkey|amqp|rabbit|kafka|broker|elastic|snowflake|jdbc|smtp)\w*(url|uri|dsn|conn)$)/i;
// How many tokens a model may use, not a token.
const COUNT_NAME = /^((\w+_)?(max|min|num|total)_(\w+_)?tokens|(\w+_)?tokens?_(limit|count|budget)|tokenizers?_\w+)$/i;
const holdsKey = (name) => SECRET_NAME.test(name) && !COUNT_NAME.test(name);
const PLAIN_NAME = /^((AWS_)?(DEFAULT_)?REGION|LOG_?LEVEL|PORT|HOST|ENV|ENVIRONMENT|STAGE|DEBUG|TZ|NODE_ENV|PYTHON\w*|OTEL_\w*|MODEL|(\w+_)?MODEL_?(ID|NAME)?)$/i;
const asText = (v) => JSON.stringify(v ?? null).replace(/%25/g, "%").replace(/%3a/gi, ":").replace(/%2f/gi, "/");

// ---- A region ----

async function inTurn(items, size, work) {
  const results = [];
  for (let n = 0; n < items.length; n += size) results.push(...(await Promise.all(items.slice(n, n + size).map(work))));
  return results;
}

// Two names that look the same once they are safe to show must not hide each other.
const put = (parts, key, part) => { parts[key] = Object.hasOwn(parts, key) ? joinParts(parts[key], part) : part; };

async function readRegion(api, readRole, region) {
  const notes = [];
  const unseen = [];
  const accountIn = (arn) => /^arn:aws[\w-]*:[\w-]+:[\w-]*:(\d{12}):/.exec(arn ?? "")?.[1];
  const idOf = (arn, id) => {
    const account = accountIn(arn);
    if (!account || !id) throw new Error("AWS listed something without an id");
    return `${region}/${account}/${idPart(id)}`;
  };

  const listed = await api.runtimes();
  const account = accountIn(listed[0]?.agentRuntimeArn);

  // Gateways give agents tools, and can also stand in front of an agent. One that can't be read
  // must not hide the others; an agent may then be easier to start than what is seen.
  const gateways = [];
  const inFront = []; // { key, parts, leadsTo }: leadsTo is left out when any agent could be behind it
  const HIDDEN = "gateways that could not be read";
  const missed = (what, err) => notes.push(`${what} in ${region} (${err.message}), so agents there may be easier to start than shown`);
  const listedGateways = await api.gateways().catch((err) => {
    missed("gateways", err);
    unseen.push(`aws:gateway:${region}/`);
    inFront.push({ key: "start/gateways", parts: [["", { unread: true, what: HIDDEN }]] });
    return [];
  });
  if (!inFront.length) inFront.push({ key: "start/gateways", parts: [["", {}]] });
  await inTurn(listedGateways, 4, async (item) => {
    const name = plain(item.name ?? item.gatewayId);
    const failed = (what) => (err) => { missed(`${what} of gateway ${name}`, err); };
    const g = (await api.gateway(item.gatewayId).catch(failed("the settings"))) ?? item;
    const targets = await api.targets(item.gatewayId).catch(failed("the targets"));
    const read = targets && await inTurn(targets, 4, async (t) => ({ t, full: await api.target(item.gatewayId, t.targetId).catch(failed(`the target ${plain(t.name ?? t.targetId)}`)) }));
    const arn = g.gatewayArn ?? (account && `arn:aws:bedrock-agentcore:${region}:${account}:gateway/${item.gatewayId}`);

    const byPolicy = ["AWS_IAM", "AUTHENTICATE_ONLY"].includes(g.authorizerType);
    const policy = byPolicy && arn ? await api.policy(arn).catch(() => undefined) : undefined;
    if (byPolicy && policy === undefined) notes.push(`the policy of gateway ${name} in ${region}`);
    const logins = gatewayLogins(g.authorizerType, policy);

    const running = !["DELETING", "FAILED", "CREATING"].includes(g.status);
    if (running) {
      const key = `start/gateways/${plain(item.gatewayId)}`;
      const named = logins.map(([end, p]) => [end, { ...p, ...(p.how ? { how: p.how.map((h) => `gateway ${name}: ${h}`) } : { what: `gateway ${name}: ${p.what}` }) }]);
      // An agent that was behind it before still is, as far as anyone knows, but with the login of now.
      // When only its policy is unread, an earlier "no login" is over, but an earlier open policy may not be.
      const now = g.authorizerType ? { maybe: {
        start: mostOpen(named.map(([, p]) => p.start ?? "unknown")), how: named.flatMap(([, p]) => p.how ?? [p.what]), ...(logins.some(([, p]) => p.unread) ? { keepPolicy: true } : {}),
      } } : {};
      const hidden = [["", { unread: true, what: HIDDEN, ...now }]];
      if (!read) inFront.push({ key, parts: hidden });
      for (const { t, full } of read ?? []) inFront.push({ key: `${key}/${plain(t.targetId)}`, ...(full ? { parts: named, leadsTo: asText(full.targetConfiguration) } : { parts: hidden }) });
    }
    if (!arn) {
      unseen.push(`aws:gateway:${region}/`);
      return;
    }
    const parts = {};
    for (const [end, p] of logins) put(parts, `login${end}`, p);
    put(parts, "tools", read ? {} : { unread: true });
    for (const { t, full } of read ?? [])
      if (!full) put(parts, `tools/${plain(t.targetId)}`, { unread: true });
      else if (full.targetConfiguration?.http) put(parts, `tools/${plain(t.targetId)}`, { front: true });
      else put(parts, `tools/${plain(t.targetId)}`, { tool: plain(full.name ?? t.name ?? t.targetId) || "unnamed tool" });
    gateways.push(gatewayFromParts("aws", { id: idOf(arn, item.gatewayId), name, active: running, more: { region } }, parts));
  });

  const agents = await inTurn(listed, 4, async (item) => {
    const { agentRuntimeArn: arn, agentRuntimeId } = item;
    const id = idOf(arn, agentRuntimeId);
    const name = plain(item.agentRuntimeName ?? id);
    let latest;
    try {
      latest = await api.runtime(agentRuntimeId);
    } catch (err) {
      unseen.push(`aws:agent:${id}`);
      notes.push(`the settings of ${name} in ${region} (${err.message})`);
      // For an agent that was never read before; else the last known state stays.
      return { ...agentFromParts("aws", { id, name, active: true, about: `AgentCore agent in ${region}`, more: { region } }, {
        start: { unread: true, what: "settings that could not be read" }, reach: { unread: true },
      }), seen_at: null };
    }

    // An endpoint can still run an older version, with another role or login.
    const parts = {};
    let versions = [["latest", latest]];
    let hidden = false;
    const olderUnread = (key, err) => {
      hidden = true;
      put(parts, `start/${key}`, { unread: true, what: "older versions that could not be read" });
      put(parts, `reach/${key}`, { unread: true });
      notes.push(`older versions of ${name} in ${region} that may still be in use (${err.message})`);
    };
    try {
      const inUse = [...new Set((await api.endpoints(agentRuntimeId)).map((e) => e.liveVersion ?? e.targetVersion).filter(Boolean).map(String))].sort();
      for (const root of ["start", "reach"]) put(parts, `${root}/versions`, {});
      const older = inUse.filter((v) => v !== String(latest.agentRuntimeVersion));
      const read = await inTurn(older, 4, (v) => api.runtime(agentRuntimeId, v).then((r) => [`versions/${plain(v)}`, r], (err) => olderUnread(`versions/${plain(v)}`, err)));
      versions = [...(inUse.length && older.length === inUse.length ? [] : versions), ...read.filter(Boolean)];
    } catch (err) {
      olderUnread("versions", err);
    }

    const which = (key, v) => (key === "latest" && v.agentRuntimeVersion ? { version: plain(v.agentRuntimeVersion) } : {});
    let byPolicy = false;
    for (const [key, v] of versions) {
      const login = ownLogin(v);
      put(parts, `start/${key}`, { ...(login ?? { byPolicy: true }), ...which(key, v) });
      if (!login) byPolicy = true;
    }
    // A version that can't be read may depend on the policy too.
    if (byPolicy || hidden) {
      const login = policyLogin(await api.policy(arn).catch(() => undefined));
      put(parts, "start/policy", login);
      if (login.unread && byPolicy) notes.push(`the policy of ${name} in ${region}`);
    }
    // An id must end there, so that one can't match a longer one.
    const isBehind = (text) => [arn, `/runtimes/${agentRuntimeId}`].some((x) => ['"', "/", ":", "?"].some((end) => text.includes(x + end)));
    for (const f of inFront)
      if (f.leadsTo === undefined || isBehind(f.leadsTo)) for (const [end, p] of f.parts) put(parts, f.key + end, p);

    const settings = new Set();
    for (const [key, v] of versions) {
      const role = /:role\/(?:.*\/)?([^/]+)$/.exec(v.roleArn ?? "")?.[1];
      // Names only. The values can be the secrets themselves.
      const names = Object.keys(isMap(v.environmentVariables) ? v.environmentVariables : {}).map(plain).sort();
      for (const n of names) settings.add(n);
      const keys = names.filter(holdsKey);
      put(parts, `reach/${key}`, {
        credentials: [...(role ? [`role ${plain(role)}`] : []), ...keys.map((k) => `environment variable ${k}`)],
        reach: packReach(keys.map((k) => ({ what: `what ${k} opens`, can: "unknown" }))),
        ...which(key, v),
      });
      const policies = role ? await readRole(role) : [["role", null]];
      for (const [end, policy] of policies)
        put(parts, `reach/${key}/${role ? `${plain(role)}/` : ""}${end}`, policy === null ? { unread: true } : { reach: packReach(reachOf([policy])) });
      if (role && policies.some(([, policy]) => policy === null)) notes.push(`all policies of the role ${plain(role)}`);
    }
    const others = [...settings].filter((k) => !holdsKey(k) && !PLAIN_NAME.test(k) && !COUNT_NAME.test(k)).sort();
    if (others.length) notes.push(`whether these settings of ${name} in ${region} hold a key: ${others.slice(0, 20).join(", ")}${others.length > 20 ? ` and ${others.length - 20} more` : ""}`);

    return agentFromParts("aws", {
      id,
      name,
      active: !["CREATING", "CREATE_FAILED", "DELETING"].includes(latest.status) && !["QUARANTINING", "QUARANTINED"].includes(latest.quarantineStatus),
      about: `AgentCore agent in ${region}`,
      more: { region },
    }, parts);
  });
  return { identities: [...agents, ...gateways], notes, unseen };
}

export async function collectAws({ accessKeyId, secretAccessKey, sessionToken, regions, fetchImpl, clock = () => new Date(), limits = LIMITS } = {}) {
  const wanted = awsRegions(regions);
  const send = client({ accessKeyId, secretAccessKey, sessionToken, fetchImpl, clock, limits });
  const readRole = iam(send, iamHome(wanted[0]));
  const roles = new Map();
  const roleOnce = (name) => roles.get(name) ?? roles.set(name, readRole(name)).get(name);

  const identities = [];
  const notes = [];
  const unseen = [];
  const failures = [];
  for (const region of wanted) {
    try {
      const r = await readRegion(agentCore(send, region), roleOnce, region);
      identities.push(...r.identities);
      notes.push(...r.notes);
      unseen.push(...r.unseen);
    } catch (err) {
      const why = `${err.message}${denied(err) ? "; check the key and that it may read AgentCore" : ""}`;
      failures.push(`${region}: ${why}`);
      unseen.push(`aws:agent:${region}/`, `aws:gateway:${region}/`);
    }
  }
  if (failures.length === wanted.length) throw new Error(failures.join("; "));
  return {
    source: "aws",
    identities: identities.sort((a, b) => (a.id < b.id ? -1 : 1)),
    coverage: { unseen: unseen.sort() },
    removedWhy: (i) => (wanted.includes(i.id.split(":")[2]?.split("/")[0]) ? "AWS no longer lists it. If the key is for another AWS account now, that is why." : "Its region is no longer in ON7S_AWS_REGIONS."),
    context: {
      notes: [
        `AWS regions other than ${wanted.join(", ")}, and other AWS accounts`,
        "agents that run outside AgentCore, such as on Lambda, ECS or EC2, and older Bedrock Agents",
        "what limits a role: Deny rules, conditions, boundaries and organization policies. The real reach can be smaller than shown",
        "what an agent's own code does, and which tools it uses through a gateway",
        "whether text written by outsiders reaches an agent that only chosen people can start",
        ...failures.map((f) => `region ${f}`),
        ...[...new Set(notes)].sort(),
      ],
    },
  };
}
