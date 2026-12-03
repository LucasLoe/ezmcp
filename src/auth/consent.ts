import { timingSafeEqual } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parseCookie } from "cookie";
import type { CookieOptions, Request, Response } from "express";
import Mustache, { type TemplateSpans } from "mustache";
import { z } from "zod";
import type { Config } from "../config.js";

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
  return parseCookie(req.headers.cookie ?? "")[name];
}

export function cookieOptions(secure: boolean, maxAge: number): CookieOptions {
  return { httpOnly: true, secure, sameSite: "lax", path: "/", maxAge };
}

function readOverride(directory: string | undefined, file: string): string | undefined {
  if (directory === undefined) return undefined;
  try {
    return readFileSync(join(directory, file), "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw new ConsentUiConfigError(`Cannot read ${file} in MCP_UI_DIR`, { cause: error });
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
  const legacyFile = `${name}.hbs`;
  const override = readOverride(directory, file);
  const legacy = override === undefined ? readOverride(directory, legacyFile) : undefined;
  const source = override ?? legacy ?? fallback;
  const description = legacy === undefined ? file : `${legacyFile} (migrate to Mustache; see README)`;
  const requiredPartial = `include exactly one top-level {{> ${partial}}}`;

  let tokens: TemplateSpans;
  try {
    tokens = Mustache.parse(source);
  } catch (error) {
    throw new ConsentUiConfigError(`Invalid ${description}: check Mustache syntax`, { cause: error });
  }

  // Only built-in partials can access the form secrets or the final redirect URL.
  let foundPartial = false;
  function validate(tokens: TemplateSpans, topLevel: boolean): void {
    for (const [kind, value, , , children] of tokens) {
      if (kind === "text" || kind === "!") continue;
      if (kind === ">") {
        if (foundPartial || !topLevel || value !== partial) {
          throw new ConsentUiConfigError(`Invalid ${description}: ${requiredPartial}`);
        }
        foundPartial = true;
        continue;
      }
      if (kind !== "name" && kind !== "#" && kind !== "^") {
        throw new ConsentUiConfigError(`Invalid ${description}: use escaped {{variables}} and standard delimiters`);
      }
      if (!variables.includes(value)) {
        throw new ConsentUiConfigError(`Invalid ${description}: use only documented template variables`);
      }
      if (Array.isArray(children)) validate(children, false);
    }
  }
  validate(tokens, true);
  if (!foundPartial) throw new ConsentUiConfigError(`Invalid ${description}: ${requiredPartial}`);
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
  res: Response,
  title: string,
  content: string,
  formAction: "self" | "none",
  customStyles: boolean,
  refreshUrl?: URL,
): void {
  const styleSource = customStyles ? "'self'" : "'none'";
  const stylesheet = customStyles ? `<link rel="stylesheet" href="${consentStylesPath}">` : "";
  res.set({
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": `default-src 'none'; style-src ${styleSource}; form-action '${formAction}'; frame-ancestors 'none'; base-uri 'none'`,
  });
  const refresh = refreshUrl ? `<meta http-equiv="refresh" content="0; url=${Mustache.escape(refreshUrl.href)}">` : "";
  res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${Mustache.escape(title)}</title>
  ${stylesheet}
  ${refresh}
</head>
<body>${content}</body>
</html>`);
}

export function createConsentPages({ appName = "Consumer App", uiDirectory }: Pick<Config, "appName" | "uiDirectory">) {
  if (uiDirectory !== undefined) {
    try {
      if (!statSync(uiDirectory).isDirectory()) {
        throw new ConsentUiConfigError("MCP_UI_DIR must point to a directory");
      }
    } catch (error) {
      if (error instanceof ConsentUiConfigError) throw error;
      throw new ConsentUiConfigError("Cannot access MCP_UI_DIR", { cause: error });
    }
  }

  const labels = loadLabels(uiDirectory);
  const consentCopy = {
    appName,
    title: `Allow access to ${appName}?`,
    permissionsSummary: `This client will be able to call ${appName} tools as you. Login requests your basic profile and verified email.`,
    allowLabel: labels.allowLabel ?? "Allow",
    denyLabel: labels.denyLabel ?? "Deny",
  };
  const approvalCopy = {
    appName,
    title: "Continue to sign in",
    message: "Sign in to finish connecting this client.",
    allowed: true,
    continueLabel: labels.continueLabel ?? "Continue to sign in",
  };
  const denialCopy = {
    appName,
    title: "Access denied",
    message: "You can return to the client that requested access.",
    allowed: false,
    continueLabel: labels.continueLabel ?? "Return to client",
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
    [...Object.keys(approvalCopy), "automatic"],
  );
  const stylesheet = readOverride(uiDirectory, "styles.css");
  const customStyles = stylesheet !== undefined;

  return {
    stylesheet,
    consent(res: Response, consentId: string, csrfToken: string, clientName: string, redirectUri: string): void {
      const view = { ...consentCopy, clientName, redirectUri, consentId, csrfToken };
      const content = Mustache.render(consentTemplate, view, { consentForm });
      renderPage(res, consentCopy.title, content, "self", customStyles);
    },
    continuation(res: Response, destination: URL, decision: "allow" | "deny"): void {
      const copy = decision === "allow" ? approvalCopy : denialCopy;
      // Chromium applies form-action to HTTP redirects after a form submission. Commit an HTML page first.
      const automatic = destination.protocol === "https:" || destination.protocol === "http:";
      const view = { ...copy, automatic, href: destination.href };
      const content = Mustache.render(continuationTemplate, view, { continueLink });
      renderPage(res, copy.title, content, "none", customStyles, automatic ? destination : undefined);
    },
  };
}
