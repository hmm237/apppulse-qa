import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { redactSecret, runStaticAudit, SAMPLE_FAILING_HTML, SYNTHETIC_DEMO_OPENAI_KEY } from "../../lib/audit";

const CLEAN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="description" content="A clean accessible demo page." />
  <title>Clean App</title>
</head>
<body>
  <main>
    <h1>Clean App</h1>
    <img src="https://example.com/hero.png" alt="Hero preview" />
    <a href="https://example.com/docs" target="_blank" rel="noopener noreferrer">Docs</a>
    <button type="button">Get started</button>
  </main>
</body>
</html>`;

describe("redactSecret", () => {
  it("redacts API keys without exposing the full value", () => {
    const raw = SYNTHETIC_DEMO_OPENAI_KEY;
    const redacted = redactSecret(raw);
    assert.equal(redacted, "sk-pro...0000");
    assert.equal(redacted.includes("SYNTHETIC"), false);
  });
});

describe("runStaticAudit", () => {
  it("scores clean HTML as READY with 100/100", () => {
    const report = runStaticAudit({ mode: "html", target: "clean.html", html: CLEAN_HTML });
    assert.equal(report.readiness, "READY");
    assert.equal(report.score, 100);
    assert.equal(report.summary.blockers, 0);
    assert.equal(report.summary.warnings, 0);
  });

  it("flags sample failing HTML as BLOCKED and redacts exposed secrets", () => {
    const report = runStaticAudit({
      mode: "html",
      target: "sample-failing-app.html",
      html: SAMPLE_FAILING_HTML
    });
    assert.equal(report.readiness, "BLOCKED");
    assert.ok(report.summary.blockers >= 2);
    assert.ok(report.summary.warnings >= 4);

    const secretFinding = report.findings.find(f => f.id === "secret-openai");
    assert.ok(secretFinding, "Expected OpenAI secret blocker finding");
    assert.equal(secretFinding.severity, "blocker");
    assert.equal(secretFinding.evidence?.includes("SYNTHETIC"), false);

    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes("sk-proj-SYNTHETIC"), false);
  });

  it("evaluates HTTP security headers in url mode", () => {
    const missingHeaders = runStaticAudit({
      mode: "url",
      target: "https://example.com/",
      html: CLEAN_HTML,
      headers: {},
      httpStatus: 200
    });
    assert.equal(missingHeaders.readiness, "NEEDS REVIEW");
    assert.ok(missingHeaders.findings.some(f => f.id === "header-csp-missing"));
    assert.ok(missingHeaders.findings.some(f => f.id === "header-hsts-missing"));
    assert.ok(missingHeaders.findings.some(f => f.id === "header-xcto-missing"));

    const hardenedHeaders = runStaticAudit({
      mode: "url",
      target: "https://example.com/",
      html: CLEAN_HTML,
      headers: {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "access-control-allow-origin": "*"
      },
      httpStatus: 200
    });
    assert.equal(hardenedHeaders.readiness, "READY");
    assert.equal(hardenedHeaders.score, 100);
  });

  it("ignores HTML comments for DOM rules, decodes title entities, and accepts img-alt inside buttons", () => {
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="description" content="Clean page" />
  <title>AppPulse QA &amp; Fix Prompts</title>
</head>
<body>
  <!-- <img src="http://commented.example.com/old.png"> <a href="#">Dead</a> -->
  <h1>Main Heading</h1>
  <button type="button"><img src="https://example.com/icon.png" alt="Settings" /></button>
</body>
</html>`;
    const report = runStaticAudit({ mode: "html", target: "comments.html", html });
    assert.equal(report.readiness, "READY");
    assert.equal(report.score, 100);
    assert.equal(report.summary.warnings, 0);
    const titleFinding = report.findings.find(f => f.id === "title-present");
    assert.equal(titleFinding?.evidence, "AppPulse QA & Fix Prompts");
    assert.ok(report.findings.some(f => f.id === "h1-present"));
    assert.ok(report.findings.some(f => f.id === "meta-description-present"));
  });

  it("detects leaked secrets in external JS bundles, zoom-disabled viewports, unlabeled inputs, wildcard CORS, and weak cookies", () => {
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no" />
  <meta name="description" content="Test" />
  <title>Test</title>
</head>
<body>
  <h1>Heading 1</h1>
  <h1>Heading 2</h1>
  <form><input type="email" placeholder="Email" /></form>
</body>
</html>`;
    const report = runStaticAudit({
      mode: "url",
      target: "https://example.com/",
      html,
      headers: {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "access-control-allow-origin": "*"
      },
      externalScripts: [
        {
          url: "https://example.com/assets/app.js",
          content: `const key = "${SYNTHETIC_DEMO_OPENAI_KEY}";`
        }
      ],
      cookieIssues: ["sid (missing Secure, HttpOnly)"]
    });
    assert.equal(report.readiness, "BLOCKED");
    assert.equal(report.scannedScripts, 1);
    assert.ok(report.findings.some(f => f.id === "secret-openai" && f.title.includes("/assets/app.js")));
    assert.ok(report.findings.some(f => f.id === "viewport-zoom-disabled"));
    assert.ok(report.findings.some(f => f.id === "form-control-unlabeled"));
    assert.ok(report.findings.some(f => f.id === "h1-multiple"));
    assert.ok(report.findings.some(f => f.id === "header-cors-wildcard"));
    assert.ok(report.findings.some(f => f.id === "cookie-flags-weak"));
  });
});

describe("repository hygiene", () => {
  it("keeps key-shaped literals out of tracked source files", () => {
    const files = execFileSync("git", ["ls-files"], { encoding: "utf8" })
      .split("\n")
      .filter(file => /\.(?:[cm]?[jt]sx?|json|ya?ml|md)$/.test(file) && file !== "package-lock.json");
    const keyShaped = /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/;
    const offenders = files.filter(file => keyShaped.test(readFileSync(file, "utf8")));
    assert.deepEqual(offenders, [], "Build demo keys at runtime (see SYNTHETIC_DEMO_OPENAI_KEY) instead of writing them out");
  });
});
