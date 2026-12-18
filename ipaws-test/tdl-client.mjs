#!/usr/bin/env node
// Three Senses -> FEMA IPAWS test lab (TDL) client. TEST messages only.
//
//   node ipaws-test/tdl-client.mjs [--input file.json]   dry run (default):
//       builds and validates the CAP Test message, prints it, reads no
//       secret, opens no connection, exits 0.
//   node ipaws-test/tdl-client.mjs --init-record          creates the send
//       record (once per machine, outside the checkout).
//   node ipaws-test/tdl-client.mjs --send-test [--input file.json]
//       runs every guard, then REFUSES: no FEMA-confirmed TDL URL is pinned
//       and WS-Security signing is not built (the Interface Design Guidance
//       is not in hand). Exit 2.
//
// It can never reach IPAWS production, WEA, EAS or NWEM: endpoint.mjs allows
// only a pinned tdl.*.fema.gov URL, the message is status Test with all four
// BLOCKCHANNELs, and there is no override. BLOCKCHANNEL does NOT keep a
// message off the TDL PUBLIC feed (README, item 3): that feed is avoided only
// because --send-test refuses until FEMA confirms a lab session that stays off it.
// Never run from CI: a test pins that no workflow references this file.

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { buildTestAlert } from "./compose-alert.mjs";
import { checkEndpoint, PINNED_TDL_SHA256, TDL_CAP_URL } from "./endpoint.mjs";
import { claim, defaultRecordPath, initRecord, readRecord, recordOutcome } from "./send-record.mjs";
import { parseXml } from "./xml.mjs";
import { validateTestAlert } from "./validate.mjs";

export class RefusedError extends Error {}

// Marks the one transport that opens a real connection: postOnce never lets a
// caller's url or pin steer it, only the module pins in endpoint.mjs.
const REAL = Symbol("real transport");

const PROXY_VARS = ["http_proxy", "https_proxy", "all_proxy", "NODE_USE_ENV_PROXY", "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_HTTPS_PROXY"];
const FLAGS = new Set(["--input", "--send-test", "--init-record", "--help"]);
export const TIMEOUT_MS = 30_000;

/** Any proxy variable, in any case, is refused: the request goes direct or not at all. */
export function checkNoProxy(env = process.env) {
  const wanted = new Set(PROXY_VARS.map((v) => v.toLowerCase()));
  const found = Object.keys(env).filter((k) => wanted.has(k.toLowerCase()) && env[k] !== undefined && env[k] !== "");
  if (found.length) throw new RefusedError(`proxy variable set (${found.join(", ")}): unset it`);
}

export function parseArgs(argv) {
  const out = { input: undefined, sendTest: false, initRecord: false, help: false };
  const seen = new Set();
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k];
    if (!FLAGS.has(a)) throw new RefusedError(`unknown flag ${a}`);
    if (seen.has(a)) throw new RefusedError(`${a} given twice`);
    seen.add(a);
    if (a === "--input") {
      out.input = argv[++k];
      if (!out.input || out.input.startsWith("--")) throw new RefusedError("--input needs a file");
    } else if (a === "--send-test") out.sendTest = true;
    else if (a === "--init-record") out.initRecord = true;
    else out.help = true;
  }
  if (out.sendTest && out.initRecord) throw new RefusedError("--send-test and --init-record are separate steps");
  if (out.help && seen.size > 1) throw new RefusedError("--help takes no other flag");
  return out;
}

/**
 * Provisional reading of a lab answer. The real IPAWS-OPEN response schema
 * is in the Interface Design Guidance, which is not in hand, so only an
 * explicit statusCode counts: "ack" needs at least one Ack and no other
 * statusCode, any Error makes it "error", and anything else is "unknown".
 * The body is read with the same strict XML reader as the alert, never a
 * regex scan: a body it refuses (truncated, two roots, an undeclared
 * prefix, over MAX_RESPONSE_CHARS) is "unknown". A status that is not an
 * integer is "error".
 */
export const MAX_RESPONSE_CHARS = 1_000_000;

export function classifyResponse(status, body) {
  if (!Number.isInteger(status) || status < 200 || status >= 300) return "error";
  const text = String(body ?? "");
  if (text.length > MAX_RESPONSE_CHARS) return "unknown";
  let root;
  try {
    root = parseXml(text);
  } catch {
    // fail-open: none, a body that is not one well-formed document is "unknown",
    // never "ack"; the identifier stays spent either way.
    return "unknown";
  }
  // Any statusCode element counts, whatever its prefix, namespace or
  // attributes; one holding an element reads as neither Ack nor Error.
  const codes = [];
  const walk = (el) => {
    if (el.local === "statusCode") codes.push(el.children.length ? null : el.text.trim());
    el.children.forEach(walk);
  };
  walk(root);
  if (codes.includes("Error")) return "error";
  if (codes.length && codes.every((c) => c === "Ack")) return "ack";
  return "unknown";
}

/**
 * Post one validated Test message once. Never retried: a timeout or a
 * network error is outcome "unknown", recorded, and the identifier stays
 * spent. A 3xx is refused (redirects are manual). Returns the outcome word;
 * the response body is never returned, printed or recorded.
 */
export async function postOnce({ xml, url, pin, transport, recordPath, env = process.env }) {
  checkNoProxy(env);
  if (transport?.[REAL] && (url !== TDL_CAP_URL || pin !== PINNED_TDL_SHA256))
    throw new RefusedError("the real transport goes only to the URL pinned in endpoint.mjs");
  const issues = validateTestAlert(xml);
  if (issues.length) throw new RefusedError(`alert refused: ${issues.map((i) => `${i.path}: ${i.problem}`).join("; ")}`);
  const endpoint = checkEndpoint(url, pin);
  if (!endpoint.ok) throw new RefusedError(`endpoint refused: ${endpoint.reason}`);
  const root = parseXml(xml);
  const identifier = root.children.find((c) => c.local === "identifier")?.text.trim();
  claim(recordPath, identifier);
  let outcome;
  try {
    const res = await transport({
      url: endpoint.canonical,
      body: xml,
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (res.status >= 300 && res.status < 400) outcome = "refused-redirect";
    else outcome = classifyResponse(res.status, res.body);
  } catch {
    // fail-open: none, a transport failure is recorded as "unknown" and the
    // identifier stays spent; the caller sees the word, never a retry.
    outcome = "unknown";
  }
  recordOutcome(recordPath, identifier, outcome);
  if (outcome === "refused-redirect") throw new RefusedError("lab answered with a redirect: refused, not followed");
  return outcome;
}

/**
 * The real transport. Refuses unless the caller passed --send-test AND a
 * credential read at run time from SSM or Bitwarden. Unreachable today: the
 * CLI refuses before it (no pinned URL, no WS-Security signing).
 */
export function makeRealTransport({ sendTest, credential }) {
  if (sendTest !== true) throw new RefusedError("real transport needs --send-test");
  if (!credential || !["ssm", "bitwarden"].includes(credential.source))
    throw new RefusedError("real transport needs a credential read from SSM or Bitwarden");
  // fetch reads process.env, whatever env a caller handed postOnce.
  checkNoProxy(process.env);
  const transport = async ({ url, body, redirect, signal }) => {
    checkNoProxy(process.env);
    const pinned = checkEndpoint(TDL_CAP_URL, PINNED_TDL_SHA256);
    if (!pinned.ok || url !== pinned.canonical) throw new RefusedError(`real transport refused: ${pinned.ok ? "not the pinned URL" : pinned.reason}`);
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "text/xml; charset=utf-8" },
      body,
      redirect,
      signal,
    });
    return { status: res.status, body: await res.text() };
  };
  transport[REAL] = true;
  return transport;
}

const SAMPLE = fileURLToPath(new URL("./sample-input.json", import.meta.url));

export async function main(argv = process.argv.slice(2), { env = process.env, out = process.stdout, home = homedir() } = {}) {
  checkNoProxy(env);
  const args = parseArgs(argv);
  if (args.help) {
    out.write("usage: tdl-client.mjs [--input file.json] [--send-test | --init-record]\n");
    return 0;
  }
  const recordPath = defaultRecordPath(home);
  if (args.initRecord) {
    const p = initRecord(recordPath);
    out.write(`send record created: ${p}\n`);
    return 0;
  }
  const input = JSON.parse(readFileSync(args.input ?? SAMPLE, "utf8"));
  const xml = buildTestAlert(input);
  if (!args.sendTest) {
    out.write(xml);
    out.write("dry run: validated offline, nothing sent, no secret read\n");
    return 0;
  }
  const endpoint = checkEndpoint(TDL_CAP_URL, PINNED_TDL_SHA256);
  if (!endpoint.ok) throw new RefusedError(`endpoint refused: ${endpoint.reason}`);
  readRecord(recordPath);
  throw new RefusedError("WS-Security signing not built: the Interface Design Guidance is not in hand");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`refused: ${e.message}\n`);
      process.exit(2);
    },
  );
}
