import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { ConsentUiConfigError, createConsentPages } from "../src/auth/consent.js";

describe("createConsentPages", () => {
  it("renders default escaped consent and continuation outcomes with security headers", async () => {
    const pages = createConsentPages({
      appName: "Portal App",
      permissionsSummary: "Read your Portal profile and billing status.",
    });

    const r1 = pages.consent("cid-1", "csrf-1", "<script>alert(1)</script>", "http://localhost:8080/cb");
    assert.match(r1.headers.get("content-type") ?? "", /^text\/html/);
    assert.equal(r1.headers.get("x-frame-options"), "DENY");
    assert.equal(r1.headers.get("cache-control"), "no-store");
    assert.match(r1.headers.get("content-security-policy") ?? "", /form-action 'self'/);
    const consent = await r1.text();
    assert.ok(consent.includes("Read your Portal profile and billing status."));
    assert.ok(!consent.includes("<script>alert(1)</script>"));
    assert.ok(consent.includes("&lt;script&gt;alert(1)&lt;&#x2F;script&gt;"));

    // HTTP continuation includes meta refresh
    const http = await pages.continuation(new URL("https://sso.example.com/auth?a=1"), "allow").text();
    assert.ok(http.includes("<meta http-equiv=\"refresh\""));
    assert.ok(http.includes("Continue to sign in"));

    // Custom scheme continuation omits meta refresh across deny, complete, and error
    for (const [outcome, expectedTitle] of [
      ["deny", "Access denied"],
      ["complete", "Sign-in complete"],
      ["error", "Sign-in failed"],
    ] as const) {
      const custom = await pages.continuation(new URL("vscode://ext/callback?code=abc"), outcome).text();
      assert.ok(!custom.includes("http-equiv=\"refresh\""));
      assert.ok(custom.includes(`<title>${expectedTitle}</title>`));
    }
  });

  it("loads examples/consumer-app/branding cleanly", async () => {
    const pages = createConsentPages({
      appName: "Consumer App",
      uiDirectory: join(process.cwd(), "examples/consumer-app/branding"),
    });
    assert.ok(typeof pages.stylesheet === "string" && pages.stylesheet.length > 0);
    const html = await pages.consent("c1", "t1", "Client", "http://localhost:9000/cb").text();
    assert.ok(html.includes("href=\"/_mcp-ui/styles.css\""));
    assert.ok(html.includes("Consumer App &middot; MCP"));
  });

  it("rejects unsafe Mustache templates via ConsentUiConfigError", () => {
    const dir = mkdtempSync(join(tmpdir(), "ezmcp-ui-"));
    try {
      writeFileSync(join(dir, "consent.mustache"), "<main>{{{clientName}}}{{> consentForm}}</main>");
      assert.throws(() => createConsentPages({ uiDirectory: dir }), ConsentUiConfigError);

      writeFileSync(join(dir, "consent.mustache"), "<main>{{csrfToken}}{{> consentForm}}</main>");
      assert.throws(() => createConsentPages({ uiDirectory: dir }), ConsentUiConfigError);

      writeFileSync(join(dir, "consent.mustache"), "<main>{{title}}</main>");
      assert.throws(() => createConsentPages({ uiDirectory: dir }), ConsentUiConfigError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ignores .hbs files and uses the default Mustache template", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ezmcp-ui-hbs-"));
    try {
      writeFileSync(join(dir, "consent.hbs"), "<main>CUSTOM HBS {{title}}{{> consentForm}}</main>");
      const pages = createConsentPages({ uiDirectory: dir });
      const html = await pages.consent("c1", "t1", "Client", "http://localhost:9000/cb").text();
      assert.ok(!html.includes("CUSTOM HBS"));
      assert.ok(html.includes("Allow access to MCP Server?"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
