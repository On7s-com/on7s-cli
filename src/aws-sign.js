// AWS Signature Version 4, for requests without a body. The secret key itself is never sent.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html

import { createHash, createHmac } from "node:crypto";

const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const hmac = (key, s) => createHmac("sha256", key).update(s).digest();
const encode = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** The headers for a request. `url` must already be encoded as it will be sent. */
export function signAws({ method = "GET", url, service, region, accessKeyId, secretAccessKey, sessionToken, now = new Date(), headers = {} }) {
  const { host, pathname, searchParams } = new URL(url);
  const time = now.toISOString().replace(/[-:]|\.\d{3}/g, "");
  const day = time.slice(0, 8);
  const all = Object.fromEntries(Object.entries({
    ...headers, host, "x-amz-date": time, ...(sessionToken ? { "x-amz-security-token": sessionToken } : {}),
  }).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/ +/g, " ")]));
  const names = Object.keys(all).sort(compare);
  const canonical = [
    method,
    pathname.split("/").map(encode).join("/"), // encoded a second time: the rule for everything but S3
    [...searchParams].map(([k, v]) => [encode(k), encode(v)]).sort((a, b) => compare(a[0], b[0]) || compare(a[1], b[1])).map((p) => p.join("=")).join("&"),
    ...names.map((n) => `${n}:${all[n]}`),
    "",
    names.join(";"),
    sha256(""),
  ].join("\n");
  const scope = `${day}/${region}/${service}/aws4_request`;
  const key = [day, region, service, "aws4_request"].reduce(hmac, `AWS4${secretAccessKey}`);
  const signature = createHmac("sha256", key).update(["AWS4-HMAC-SHA256", time, scope, sha256(canonical)].join("\n")).digest("hex");
  const { host: _, ...sent } = all; // fetch sets it
  return { ...sent, authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` };
}
