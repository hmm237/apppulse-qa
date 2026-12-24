import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(process.cwd());
const MCP_PATH = join(REPO_ROOT, "bin", "apppulse-mcp.ts");

describe("apppulse-mcp stdio server", () => {
  it("handles initialize, tools/list, and tools/call (audit_html) over JSON-RPC 2.0", () => {
    const input = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "audit_html",
          arguments: {
            label: "mcp-clean.html",
            html: `<!DOCTYPE html><html lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="Clean"><title>Clean</title></head><body><h1>Clean</h1></body></html>`
          }
        }
      })
    ].join("\n") + "\n";

    const proc = spawnSync(process.execPath, ["--import", "tsx", MCP_PATH], {
      cwd: REPO_ROOT,
      input,
      encoding: "utf8"
    });

    assert.equal(proc.status, 0, `MCP server exited ${proc.status}: ${proc.stderr}`);
    const lines = proc.stdout.trim().split(/\r?\n/).map(line => JSON.parse(line));
    assert.equal(lines.length, 3);
    assert.equal(lines[0].result.serverInfo.name, "apppulse-qa");

    const toolNames = lines[1].result.tools.map((t: { name: string }) => t.name);
    assert.deepEqual(toolNames, ["audit_url", "audit_html", "audit_sitemap", "compare_bundles"]);

    for (const tool of lines[1].result.tools) {
      assert.deepEqual(
        Object.keys(tool.annotations ?? {}).sort(),
        ["destructiveHint", "idempotentHint", "openWorldHint", "readOnlyHint"],
        `${tool.name} must declare all four annotation hints`
      );
      assert.equal(tool.annotations.readOnlyHint, true, `${tool.name} should be read-only`);
      assert.equal(tool.annotations.destructiveHint, false, `${tool.name} should not be destructive`);
    }

    const auditPayload = JSON.parse(lines[2].result.content[0].text);
    assert.equal(auditPayload.report.score, 100);
    assert.equal(auditPayload.report.readiness, "READY");
  });
});
