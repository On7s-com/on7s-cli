// The sources a scan can read. Each has the variables that turn it on, and how to collect it.

import { collectAnthropic } from "./collectors/anthropic.js";
import { collectAws } from "./collectors/aws.js";
import { collectGithub } from "./collectors/github.js";
import { collectN8n } from "./collectors/n8n.js";
import { collectOpenai } from "./collectors/openai.js";
import { collectSlack } from "./collectors/slack.js";
import { collectFile, findSourceFiles, nameProblem } from "./source-files.js";

export const SOURCES = [
  {
    name: "anthropic",
    needs: ["ANTHROPIC_ADMIN_KEY"],
    collect: (env, opts) => collectAnthropic({ adminKey: env.ANTHROPIC_ADMIN_KEY, baseUrl: env.ANTHROPIC_BASE_URL || undefined, ...opts }),
  },
  {
    name: "aws",
    // The regions are needed too, so that AWS keys set for something else don't start a scan.
    needs: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "ON7S_AWS_REGIONS"],
    collect: (env, { fetchImpl }) => collectAws({
      accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN || undefined,
      regions: env.ON7S_AWS_REGIONS, fetchImpl,
    }),
  },
  {
    name: "github",
    needs: ["GITHUB_TOKEN", "ON7S_GITHUB_OWNER"],
    collect: (env, opts) => collectGithub({
      token: env.GITHUB_TOKEN, owner: env.ON7S_GITHUB_OWNER, baseUrl: env.GITHUB_API_URL || undefined,
      readRuns: env.ON7S_GITHUB_RUNS === "true", ...opts,
    }),
  },
  {
    name: "n8n",
    needs: ["N8N_URL", "N8N_API_KEY"],
    collect: (env, { fetchImpl }) => collectN8n({ url: env.N8N_URL, apiKey: env.N8N_API_KEY, fetchImpl }),
  },
  {
    name: "openai",
    needs: ["OPENAI_ADMIN_KEY"],
    collect: (env, opts) => collectOpenai({ adminKey: env.OPENAI_ADMIN_KEY, baseUrl: env.OPENAI_BASE_URL || undefined, ...opts }),
  },
  {
    name: "slack",
    needs: ["SLACK_TOKEN"],
    collect: (env, opts) => collectSlack({ token: env.SLACK_TOKEN, baseUrl: env.SLACK_BASE_URL || undefined, ...opts }),
  },
];

/** The sources people added with a file, in the same shape as the built-in ones. */
export async function fileSources(dir) {
  const files = await findSourceFiles(dir);
  const builtIn = SOURCES.map((s) => s.name);
  return files.map((f) => ({
    name: f.name,
    file: f.file,
    collect: async (env, opts) => {
      const problem = nameProblem(f, files, builtIn);
      if (problem) throw new Error(problem);
      return collectFile(f, { env, ...opts });
    },
  }));
}

/** The sources whose variables are all set, and those added with a file. */
export function configuredSources(env, files = []) {
  const found = [...SOURCES.filter((s) => s.needs.every((name) => env[name])), ...files];
  if (!found.length) {
    const needs = SOURCES.map((s) => s.needs.join(" + "));
    throw new Error(`No sources configured. Set ${needs.slice(0, -1).join(", ")}, and/or ${needs.at(-1)}. Or add a file to the registry's sources folder.`);
  }
  return found;
}
