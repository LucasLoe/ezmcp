import { timingSafeEqual } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parseCookie } from "cookie";
import Mustache, { type TemplateSpans } from "mustache";
import { z } from "zod";
export interface ConsentPageOptions {
  appName?: string;
  uiDirectory?: string;
  permissionsSummary?: string;
}

export const consentStylesPath = "/_mcp-ui/styles.css";

const defaultConsent = `
  <main>
    <h1>{{title}}</h1>
    <p>{{permissionsSummary}}</p>
    <dl>
      <dt>Client</dt>
      <dd>{{clientName}} (name supplied by the client)</dd>
      <dt>Redirect destination</dt>
      <dd>{{redirectUri}}</dd>
    </dl>
    {{> consentForm}}
  </main>`;

const defaultContinuation = `
  <main>
    <h1>{{title}}</h1>
    <p>{{message}}</p>
    {{> continueLink}}
  </main>`;

const consentForm = `
    <form class="actions" method="post" action="/consent">
      <input type="hidden" name="consentId" value="{{consentId}}">
      <input type="hidden" name="csrfToken" value="{{csrfToken}}">
      <button class="button" type="submit" name="decision" value="deny">{{denyLabel}}</button>
      <button class="button primary" type="submit" name="decision" value="allow">{{allowLabel}}</button>
    </form>`;

const continueLink = `
    <div class="actions">
      <a class="button primary" href="{{href}}">{{continueLabel}}</a>
    </div>`;

const buttonLabel = z.string().trim().min(1).optional();
const labelsSchema = z.strictObject({
  allowLabel: buttonLabel,
  denyLabel: buttonLabel,
  continueLabel: buttonLabel,
});

export class ConsentUiConfigError extends Error {}

export function sameSecret(actual: string | undefined, expected: string): boolean {
  if (!actual) return false;
  const a = Buffer.from(actual);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function browserCookie(req: Request, name: string): string | undefined {
  return parseCookie(req.headers.get("cookie") ?? "")[name];
}

function readOverride(directory: string | undefined, file: string): string | undefined {
  if (directory === undefined) return undefined;
  try {
    return readFileSync(join(directory, file), "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw new ConsentUiConfigError(`Cannot read ${file} in ui.directory`, { cause: error });
  }
}

function loadTemplate(
  directory: string | undefined,
  name: "consent" | "continue",
  fallback: string,
  partial: "consentForm" | "continueLink",
  variables: string[],
): string {
  const file = `${name}.mustache`;
  const source = readOverride(directory, file) ?? fallback;
  const requiredPartial = `include exactly one top-level {{> ${partial}}}`;

  let tokens: TemplateSpans;
  try {
    tokens = Mustache.parse(source);
  } catch (error) {
    throw new ConsentUiConfigError(`Invalid ${file}: check Mustache syntax`, { cause: error });
  }

  // Only built-in partials can access the form secrets or the final redirect URL.
  let foundPartial = false;
  function validate(tokens: TemplateSpans, topLevel: boolean): void {
    for (const [kind, value, , , children] of tokens) {
      if (kind === "text" || kind === "!") continue;
      if (kind === ">") {
        if (foundPartial || !topLevel || value !== partial) {
          throw new ConsentUiConfigError(`Invalid ${file}: ${requiredPartial}`);
        }
        foundPartial = true;
        continue;
      }
      if (kind !== "name" && kind !== "#" && kind !== "^") {
        throw new ConsentUiConfigError(`Invalid ${file}: use escaped {{variables}} and standard delimiters`);
      }
      if (!variables.includes(value)) {
        throw new ConsentUiConfigError(`Invalid ${file}: use only documented template variables`);
      }
      if (Array.isArray(children)) validate(children, false);
    }
  }
  validate(tokens, true);
  if (!foundPartial) throw new ConsentUiConfigError(`Invalid ${file}: ${requiredPartial}`);
  return source;
}

function loadLabels(directory: string | undefined): z.infer<typeof labelsSchema> {
  const source = readOverride(directory, "labels.json");
  if (source === undefined) return {};
  try {
    return labelsSchema.parse(JSON.parse(source));
  } catch {
    throw new ConsentUiConfigError("Invalid labels.json: expected non-empty strings for allowLabel, denyLabel, or continueLabel");
  }
}

function renderPage(
  title: string,
  content: string,
  formAction: "self" | "none",
  customStyles: boolean,
  refreshUrl?: URL,
): Response {
  const styleSource = customStyles ? "'self'" : "'none'";
  const stylesheet = customStyles ? `<link rel="stylesheet" href="${consentStylesPath}">` : "";
  const refresh = refreshUrl ? `<meta http-equiv="refresh" content="0; url=${Mustache.escape(refreshUrl.href)}">` : "";
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${Mustache.escape(title)}</title>
  ${stylesheet}
  ${refresh}
</head>
<body>${content}</body>
</html>`;
  return new Response(html, {
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "text/html; charset=utf-8",
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": `default-src 'none'; style-src ${styleSource}; form-action '${formAction}'; frame-ancestors 'none'; base-uri 'none'`,
    },
  });
}

export function createConsentPages({
  appName = "MCP Server",
  uiDirectory,
  permissionsSummary,
}: ConsentPageOptions = {}) {
  if (uiDirectory !== undefined) {
    try {
      if (!statSync(uiDirectory).isDirectory()) {
        throw new ConsentUiConfigError("ui.directory must point to a directory");
      }
    } catch (error) {
      if (error instanceof ConsentUiConfigError) throw error;
      throw new ConsentUiConfigError("Cannot access ui.directory", { cause: error });
    }
  }

  const labels = loadLabels(uiDirectory);
  const consentCopy = {
    appName,
    title: `Allow access to ${appName}?`,
    permissionsSummary:
      permissionsSummary ??
      `This client will be able to call ${appName} tools as you. Login requests your basic profile and verified email.`,
    allowLabel: labels.allowLabel ?? "Allow",
    denyLabel: labels.denyLabel ?? "Deny",
  };
  const continuationCopy = {
    allow: {
      appName,
      title: "Continue to sign in",
      message: "Sign in to finish connecting this client.",
      allowed: true,
      continueLabel: labels.continueLabel ?? "Continue to sign in",
    },
    deny: {
      appName,
      title: "Access denied",
      message: "You can return to the client that requested access.",
      allowed: false,
      continueLabel: labels.continueLabel ?? "Return to client",
    },
    complete: {
      appName,
      title: "Sign-in complete",
      message: "Return to the client to finish connecting.",
      allowed: true,
      continueLabel: labels.continueLabel ?? "Return to client",
    },
    error: {
      appName,
      title: "Sign-in failed",
      message: "Sign-in could not be completed. Return to the client to try again.",
      allowed: false,
      continueLabel: labels.continueLabel ?? "Return to client",
    },
  };

  const consentTemplate = loadTemplate(
    uiDirectory,
    "consent",
    defaultConsent,
    "consentForm",
    [...Object.keys(consentCopy), "clientName", "redirectUri"],
  );
  const continuationTemplate = loadTemplate(
    uiDirectory,
    "continue",
    defaultContinuation,
    "continueLink",
    [...Object.keys(continuationCopy.allow), "automatic"],
  );
  const stylesheet = readOverride(uiDirectory, "styles.css");
  const customStyles = stylesheet !== undefined;

  return {
    stylesheet,
    consent(consentId: string, csrfToken: string, clientName: string, redirectUri: string): Response {
      const view = { ...consentCopy, clientName, redirectUri, consentId, csrfToken };
      const content = Mustache.render(consentTemplate, view, { consentForm });
      return renderPage(consentCopy.title, content, "self", customStyles);
    },
    continuation(destination: URL, outcome: "allow" | "deny" | "complete" | "error"): Response {
      const copy = continuationCopy[outcome];
      // Chromium applies form-action to HTTP redirects after a form submission. Commit an HTML page first.
      const automatic = destination.protocol === "https:" || destination.protocol === "http:";
      const view = { ...copy, automatic, href: destination.href };
      const content = Mustache.render(continuationTemplate, view, { continueLink });
      return renderPage(copy.title, content, "none", customStyles, automatic ? destination : undefined);
    },
  };
}
