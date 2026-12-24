#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { runStaticAudit } from "../lib/audit";
import { compareEvidenceBundles, validateEvidenceBundle } from "../lib/bundle";
import {
  generateBriefMarkdown,
  generateBundleBriefMarkdown,
  generateBundleFixPrompt,
  generateFixPrompt,
  generateSiteBriefMarkdown,
  generateSiteFixPrompt
} from "../lib/prompts";
import { runSiteAudit } from "../lib/sitemap";
import { safeFetchHtml, safeFetchSameOriginScripts } from "../lib/target-safety";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

// Every tool only reads: audit_url and audit_sitemap fetch public HTTPS pages,
// audit_html checks the HTML it is given, and compare_bundles reads two local JSON
// files. None of them writes files, sends data anywhere or changes any state.
const TOOLS = [
  {
    name: "audit_url",
    description:
      "Run an SSRF-safe AppPulse QA static audit + same-origin JS bundle secret scan on a public HTTPS URL. Returns score, readiness, findings, BRIEF.md, and a copy-paste AI Fix Prompt.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public HTTPS URL to audit (e.g. https://example.com)." }
      },
      required: ["url"]
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: "audit_html",
    description:
      "Run an AppPulse QA static security, mobile UX, and accessibility audit on raw HTML source.",
    inputSchema: {
      type: "object",
      properties: {
        html: { type: "string", description: "Raw HTML source string." },
        label: { type: "string", description: "Optional filename or label (default: inline.html)." }
      },
      required: ["html"]
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "audit_sitemap",
    description:
      "Crawl sitemap.xml (or internal links) for a public HTTPS site and audit up to 12 routes in one call, returning aggregated cross-page issues and a site-wide AI Fix Prompt.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Site root HTTPS URL (e.g. https://example.com)." },
        maxPages: { type: "number", description: "Max pages to audit (1-12, default 8)." }
      },
      required: ["url"]
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: "compare_bundles",
    description:
      "Compare two local apppulse-bundle.json files (baseline vs candidate) for Playwright runtime and Pixelmatch visual regressions.",
    inputSchema: {
      type: "object",
      properties: {
        baselinePath: { type: "string", description: "Path to approved baseline apppulse-bundle.json." },
        candidatePath: { type: "string", description: "Path to candidate apppulse-bundle.json." },
        tolerance: { type: "number", description: "Pixel diff tolerance percent (0-5, default 0.1)." }
      },
      required: ["baselinePath", "candidatePath"]
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  }
];

function sendResponse(id: string | number | null, result?: unknown, error?: { code: number; message: string }) {
  const payload = error
    ? { jsonrpc: "2.0", id, error }
    : { jsonrpc: "2.0", id, result };
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

async function handleToolCall(name: string, args: Record<string, unknown>) {
  if (name === "audit_url") {
    const url = typeof args.url === "string" ? args.url.trim() : "";
    if (!url) throw new Error("Missing required string argument: url");
    const fetched = await safeFetchHtml(url);
    const externalScripts = await safeFetchSameOriginScripts(fetched.finalUrl, fetched.html);
    const report = runStaticAudit({
      mode: "url",
      target: fetched.finalUrl,
      html: fetched.html,
      headers: fetched.headers,
      httpStatus: fetched.status,
      byteLength: fetched.byteLength,
      durationMs: fetched.durationMs,
      externalScripts,
      cookieIssues: fetched.cookieIssues,
      redirectChain: fetched.redirectChain
    });
    return {
      report,
      briefMarkdown: generateBriefMarkdown(report),
      fixPrompt: generateFixPrompt(report)
    };
  }

  if (name === "audit_html") {
    const html = typeof args.html === "string" ? args.html : "";
    if (!html.trim()) throw new Error("Missing required string argument: html");
    const label = typeof args.label === "string" && args.label.trim() ? args.label.trim() : "inline.html";
    const report = runStaticAudit({ mode: "html", target: label, html });
    return {
      report,
      briefMarkdown: generateBriefMarkdown(report),
      fixPrompt: generateFixPrompt(report)
    };
  }

  if (name === "audit_sitemap") {
    const url = typeof args.url === "string" ? args.url.trim() : "";
    if (!url) throw new Error("Missing required string argument: url");
    const maxPages = typeof args.maxPages === "number" ? args.maxPages : 8;
    const report = await runSiteAudit(url, { maxPages });
    return {
      report,
      briefMarkdown: generateSiteBriefMarkdown(report),
      fixPrompt: generateSiteFixPrompt(report)
    };
  }

  if (name === "compare_bundles") {
    const baselinePath = typeof args.baselinePath === "string" ? args.baselinePath.trim() : "";
    const candidatePath = typeof args.candidatePath === "string" ? args.candidatePath.trim() : "";
    if (!baselinePath || !candidatePath) {
      throw new Error("Missing required string arguments: baselinePath and candidatePath");
    }
    const tolerance = typeof args.tolerance === "number" ? args.tolerance : 0.1;
    const baseline = validateEvidenceBundle(JSON.parse(await readFile(resolve(baselinePath), "utf8")));
    const candidate = validateEvidenceBundle(JSON.parse(await readFile(resolve(candidatePath), "utf8")));
    const comparison = compareEvidenceBundles(baseline, candidate, tolerance);
    return {
      verdict: comparison.verdict,
      scoreDelta: comparison.scoreDelta,
      staticDiff: comparison.staticDiff,
      runtimeDiffs: comparison.runtimeDiffs,
      visualDiffs: comparison.visualDiffs.map(v => ({
        viewport: v.viewport,
        status: v.status,
        percent: v.percent,
        changedPixels: v.changedPixels,
        tolerance: v.tolerance,
        error: v.error
      })),
      briefMarkdown: generateBundleBriefMarkdown(candidate, comparison),
      fixPrompt: generateBundleFixPrompt(candidate, comparison)
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

export async function handleJsonRpcMessage(req: JsonRpcRequest): Promise<void> {
  if (req.method === "notifications/initialized") return;

  const id = req.id ?? null;

  if (req.method === "initialize") {
    sendResponse(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "apppulse-qa", version: "0.2.0" }
    });
    return;
  }

  if (req.method === "ping") {
    sendResponse(id, {});
    return;
  }

  if (req.method === "tools/list") {
    sendResponse(id, { tools: TOOLS });
    return;
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    try {
      const output = await handleToolCall(name, toolArgs);
      sendResponse(id, {
        content: [{ type: "text", text: JSON.stringify(output, null, 2) }]
      });
    } catch (err) {
      sendResponse(id, {
        isError: true,
        content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }]
      });
    }
    return;
  }

  if (req.id !== undefined) {
    sendResponse(id, undefined, { code: -32601, message: `Method not found: ${req.method}` });
  }
}

function startStdioServer() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", line => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      sendResponse(null, undefined, { code: -32700, message: "Parse error" });
      return;
    }
    void handleJsonRpcMessage(parsed);
  });
}

startStdioServer();
