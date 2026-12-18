import "./no-network.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync, chmodSync } from "node:fs";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildTestAlert } from "./compose-alert.mjs";
import { canonicalUrl, checkEndpoint, PINNED_TDL_SHA256, sha256, TDL_CAP_URL } from "./endpoint.mjs";
import { claim, defaultRecordPath, initRecord, readRecord, SendRecordError } from "./send-record.mjs";
import { checkNoProxy, classifyResponse, main, makeRealTransport, MAX_RESPONSE_CHARS, parseArgs, postOnce, RefusedError } from "./tdl-client.mjs";

const SAMPLE = JSON.parse(readFileSync(new URL("./sample-input.json", import.meta.url)));
const XML = buildTestAlert(SAMPLE);
const TDL = "https://tdl.example-lab.fema.gov/cap/post";
const pinOf = (url) => sha256(canonicalUrl(new URL(url)));
const freshRecord = () => {
  const dir = mkdtempSync(join(tmpdir(), "ipaws-record-"));
  return initRecord(join(dir, "state", "sent-identifiers.jsonl"));
};
const sink = () => {
  let text = "";
  return { write: (s) => (text += s), get text() { return text; } };
};
const NO_ENV = { HOME: "/nonexistent" };

// ---------- the endpoint allow list ----------

test("nothing is pinned today: every send is refused until FEMA confirms the URL", () => {
  assert.equal(TDL_CAP_URL, null);
  assert.equal(PINNED_TDL_SHA256, null);
  assert.equal(checkEndpoint(TDL_CAP_URL).ok, false);
  assert.equal(checkEndpoint(TDL).ok, false, "a TDL-shaped URL with no pin is refused");
});

test("an exact pinned TDL URL is allowed; the default port is canonical", () => {
  assert.deepEqual(checkEndpoint(TDL, pinOf(TDL)), { ok: true, canonical: "https://tdl.example-lab.fema.gov:443/cap/post" });
  assert.equal(checkEndpoint("https://tdl.example-lab.fema.gov:443/cap/post", pinOf(TDL)).ok, true);
});

test("production and public-feed hosts are refused even when pinned", () => {
  for (const url of [
    "https://apps.fema.gov/IPAWS_CAPService/IPAWS",
    "https://apps.integration.fema.gov/IPAWS_CAPService/IPAWS",
    "https://www.fema.gov/x",
    "https://ipaws.fema.gov/x",
  ])
    assert.equal(checkEndpoint(url, pinOf(url)).ok, false, url);
});

test("look-alike hosts and URL tricks are refused", () => {
  // userinfo assembled at run time: a literal one trips secret scanners.
  const userinfo = ["user", "pw"].join(":") + "@";
  for (const url of [
    "https://tdl.fema.gov.evil.example/cap/post",
    "https://tdlfema.gov/cap/post",
    "https://xtdl.example-lab.fema.gov/cap/post",
    "http://tdl.example-lab.fema.gov/cap/post",
    `https://${userinfo}tdl.example-lab.fema.gov/cap/post`,
    "https://tdl.example-lab.fema.gov:8443/cap/post",
    "https://tdl.example-lab.fema.gov/cap/post?x=1",
    "https://tdl.example-lab.fema.gov/cap/post#x",
  ])
    assert.equal(checkEndpoint(url, pinOf(url.replace(/[?#].*$/, ""))).ok, false, url);
  assert.equal(checkEndpoint("https://tdl.example-lab.fema.gov/cap/other", pinOf(TDL)).ok, false, "pin mismatch");
});

// ---------- proxies and flags ----------

test("any proxy variable, in any case, is refused", () => {
  for (const name of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY", "NODE_USE_ENV_PROXY"])
    assert.throws(() => checkNoProxy({ [name]: "http://proxy:3128" }), RefusedError, name);
  checkNoProxy({ NO_PROXY: "localhost" });
});

test("unknown flags are refused, and dry run is the default", () => {
  assert.throws(() => parseArgs(["--url", "https://apps.fema.gov"]), RefusedError);
  assert.throws(() => parseArgs(["--send-test", "--init-record"]), RefusedError);
  assert.deepEqual(parseArgs([]), { input: undefined, sendTest: false, initRecord: false, help: false });
  assert.throws(() => parseArgs(["--input", "--send-test"]), /needs a file/);
  assert.throws(() => parseArgs(["--input", "a.json", "--input", "b.json"]), /twice/);
  assert.throws(() => parseArgs(["--send-test", "--send-test"]), /twice/);
  assert.throws(() => parseArgs(["--help", "--send-test"]), /no other flag/);
  assert.equal(parseArgs(["--help"]).help, true);
});

test("the dry run prints a validated Test message and needs no record or secret", async () => {
  const out = sink();
  assert.equal(await main([], { env: NO_ENV, out }), 0);
  assert.match(out.text, /<status>Test<\/status>/);
  assert.match(out.text, /nothing sent, no secret read/);
});

test("--send-test refuses today, before any record or credential is touched", async () => {
  const home = mkdtempSync(join(tmpdir(), "ipaws-home-"));
  await assert.rejects(main(["--send-test"], { env: NO_ENV, out: sink(), home }), /no TDL URL confirmed by FEMA/);
  await assert.rejects(main([], { env: { ...NO_ENV, HTTPS_PROXY: "x" }, out: sink(), home }), RefusedError);
  assert.deepEqual(readdirSync(home), [], "no record, state directory or credential file was created");
});

// ---------- postOnce: one post, never retried ----------

const fake = (answer) => {
  const calls = [];
  const transport = async (req) => {
    calls.push(req);
    if (answer instanceof Error) throw answer;
    return answer;
  };
  return { calls, transport };
};
const post = (transport, recordPath, over = {}) =>
  postOnce({ xml: XML, url: TDL, pin: pinOf(TDL), transport, recordPath, env: {}, ...over });

test("an Ack is recorded once, posted to the canonical URL with manual redirects", async () => {
  const rec = freshRecord();
  const { calls, transport } = fake({ status: 200, body: "<r><statusCode>Ack</statusCode></r>" });
  assert.equal(await post(transport, rec), "ack");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://tdl.example-lab.fema.gov:443/cap/post");
  assert.equal(calls[0].redirect, "manual");
  assert.deepEqual(readRecord(rec).map((e) => [e.event, e.outcome ?? null]), [["claim", null], ["outcome", "ack"]]);
});

test("a resend of the same identifier is refused from the send record", async () => {
  const rec = freshRecord();
  const { calls, transport } = fake({ status: 200, body: "<statusCode>Ack</statusCode>" });
  await post(transport, rec);
  await assert.rejects(post(transport, rec), SendRecordError);
  assert.equal(calls.length, 1, "the second call never reached the transport");
});

test("a 3xx answer is refused, not followed, and the identifier stays spent", async () => {
  const rec = freshRecord();
  const { calls, transport } = fake({ status: 302, body: "" });
  await assert.rejects(post(transport, rec), /redirect/);
  assert.equal(calls.length, 1);
  assert.equal(readRecord(rec).at(-1).outcome, "refused-redirect");
});

test("a timeout is outcome unknown, recorded, and never retried", async () => {
  const rec = freshRecord();
  const { calls, transport } = fake(Object.assign(new Error("timeout"), { name: "TimeoutError" }));
  assert.equal(await post(transport, rec), "unknown");
  assert.equal(calls.length, 1);
  await assert.rejects(post(transport, rec), SendRecordError);
  assert.equal(calls.length, 1);
});

test("postOnce refuses a non-Test message, a proxy, or a bad endpoint before claiming", async () => {
  const rec = freshRecord();
  const { calls, transport } = fake({ status: 200, body: "" });
  await assert.rejects(post(transport, rec, { xml: XML.replace("<status>Test</status>", "<status>Actual</status>") }), /alert refused/);
  await assert.rejects(post(transport, rec, { env: { https_proxy: "x" } }), /proxy/);
  await assert.rejects(post(transport, rec, { url: "https://apps.fema.gov/x", pin: pinOf("https://apps.fema.gov/x") }), /endpoint refused/);
  await assert.rejects(post(transport, rec, { pin: null }), /endpoint refused/);
  assert.equal(calls.length, 0);
  assert.deepEqual(readRecord(rec), []);
});

test("the provisional classifier only trusts an explicit Ack", () => {
  const r = (inner) => `<r xmlns:ns2="u" xmlns:p="u">${inner}</r>`;
  assert.equal(classifyResponse(200, r("<ns2:statusCode>Ack</ns2:statusCode>")), "ack");
  assert.equal(classifyResponse(200, "<statusCode>Error</statusCode>"), "error");
  assert.equal(classifyResponse(200, "<html>ok</html>"), "unknown");
  assert.equal(classifyResponse(200, ""), "unknown");
  assert.equal(classifyResponse(500, "<statusCode>Ack</statusCode>"), "error");
  assert.equal(classifyResponse(200, r("<statusCode>Ack</statusCode><statusCode>Error</statusCode>")), "error", "any Error wins");
  assert.equal(classifyResponse(200, r("<!-- <statusCode>Ack</statusCode> -->")), "unknown", "a comment is not an answer");
  assert.equal(classifyResponse(200, r("<statusCode>Ack</statusCode><statusCode>Pending</statusCode>")), "unknown");
  assert.equal(classifyResponse("200", "<statusCode>Ack</statusCode>"), "error", "status must be an integer");
  assert.equal(classifyResponse(200.5, "<statusCode>Ack</statusCode>"), "error");
  for (const odd of ["<statusCode xmlns='u'>Error</statusCode>", "<statusCode><![CDATA[Error]]></statusCode>", "<p:statusCode a='1'>Error</p:statusCode>", "<statusCode><!---->Error</statusCode>"])
    assert.equal(classifyResponse(200, r(`<statusCode>Ack</statusCode>${odd}`)), "error", odd);
  assert.equal(classifyResponse(200, r("<statusCode>Ack</statusCode><statusCode><b>Error</b></statusCode>")), "unknown");
  assert.equal(classifyResponse(200, r("<p:statusCode a='1'><![CDATA[Ack]]></p:statusCode>")), "ack");
  // CDATA and comment text is never markup; another element name, an empty
  // statusCode or a comment splitting the word is no Ack.
  for (const fake of [
    "<x><![CDATA[<statusCode>Ack</statusCode>]]></x>",
    "<statusCode-old>Ack</statusCode-old>",
    "<statusCode/>Ack<x/>",
    "<statusCode />Ack<x/>",
    "<statusCode>Ack<!-- x -->Error</statusCode>",
    "<statusCode>Ack<b/></statusCode>",
    "<statusCode>Ack</statusCode><![CDATA[ <!-- ]]><statusCode>Pending</statusCode><!-- -->",
  ])
    assert.equal(classifyResponse(200, r(fake)), "unknown", fake);
  assert.equal(classifyResponse(200, r("<statusCode>Ack</statusCode><![CDATA[ <!-- ]]><statusCode>Error</statusCode><!-- -->")), "error");
  assert.equal(classifyResponse(200, r("<statusCode><!-- <![CDATA[ -->Ack</statusCode>")), "ack");
  // A body the strict reader refuses is never "ack": truncated, unclosed
  // comment or CDATA, two roots, an undeclared prefix, oversized.
  for (const broken of [
    r("<statusCode>Ack</statusCode>").slice(0, -4),
    "<statusCode>Ack</statusCode><statusCode>Error",
    "<r><statusCode>Ack</statusCode><!-- <statusCode>Error</statusCode></r>",
    "<r><statusCode>Ack</statusCode><![CDATA[x</r>",
    "<statusCode>Ack</statusCode><statusCode>Ack</statusCode>",
    "<ns2:statusCode>Ack</ns2:statusCode>",
    `<statusCode>Ack</statusCode><!--${"x".repeat(MAX_RESPONSE_CHARS)}-->`,
  ])
    assert.equal(classifyResponse(200, broken), "unknown", broken.slice(0, 80));
});

test("the classifier stays fast on an adversarial body", () => {
  for (const unit of ["<statusCode /", "<statusCode ", "<p:statusCode ", "<a>", "<a x='1' "]) {
    const started = process.hrtime.bigint();
    assert.equal(classifyResponse(200, unit.repeat(Math.floor(200_000 / unit.length))), "unknown");
    assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 1000, unit);
  }
});

// ---------- the send record ----------

test("the send record is O_EXCL, mode 0600, and a missing one refuses sends", async () => {
  const rec = freshRecord();
  assert.equal(statSync(rec).mode & 0o777, 0o600);
  assert.throws(() => initRecord(rec), /never re-created/);
  const missing = join(mkdtempSync(join(tmpdir(), "ipaws-none-")), "x.jsonl");
  assert.throws(() => readRecord(missing), /no send record/);
  const { calls, transport } = fake({ status: 200, body: "" });
  await assert.rejects(post(transport, missing), /no send record/);
  assert.equal(calls.length, 0);
});

test("a loosely permissioned or corrupt record refuses sends", () => {
  const rec = freshRecord();
  chmodSync(rec, 0o644);
  assert.throws(() => claim(rec, "X"), /0600/);
  chmodSync(rec, 0o600);
  writeFileSync(rec, "not json\n");
  assert.throws(() => claim(rec, "X"), /not JSON/);
});

test("the record path is fixed under home, outside the checkout, and refused inside it", () => {
  assert.equal(defaultRecordPath("/h"), "/h/.local/state/three-senses-ipaws/sent-identifiers.jsonl");
  assert.match(defaultRecordPath(), /\.local\/state\/three-senses-ipaws\/sent-identifiers\.jsonl$/);
  assert.throws(() => initRecord(new URL("./record.jsonl", import.meta.url).pathname), /outside the repository/);
});

test("a symlink into the checkout does not move the record inside it", () => {
  const dir = mkdtempSync(join(tmpdir(), "ipaws-link-"));
  const inside = new URL("./", import.meta.url).pathname;
  symlinkSync(inside, join(dir, "repo"));
  assert.throws(() => initRecord(join(dir, "repo", "new-state", "r.jsonl")), /outside the repository/);
  assert.equal(existsSync(join(inside, "new-state")), false, "nothing was created in the checkout");
});

test("a claim is atomic: an existing claim lock refuses the identifier", () => {
  const rec = freshRecord();
  claim(rec, "A");
  assert.throws(() => claim(rec, "A"), SendRecordError);
  const rec2 = freshRecord();
  const lock = join(rec2, "..", "claims", sha256("B"));
  writeFileSync(lock, "");
  assert.throws(() => claim(rec2, "B"), /already sent or claimed/, "a lock with no record line still refuses");
  assert.throws(() => claim(rec2, ""), /no identifier/);
});

test("of many processes racing to claim one identifier, exactly one wins", () => {
  const rec = freshRecord();
  const mod = new URL("./send-record.mjs", import.meta.url).href;
  const script = `import { claim } from ${JSON.stringify(mod)};
    const sab = new Int32Array(new SharedArrayBuffer(4)); Atomics.wait(sab, 0, 0, Number(process.argv[1]) - Date.now());
    try { claim(${JSON.stringify(rec)}, "RACE"); process.stdout.write("won"); } catch { process.stdout.write("lost"); }`;
  const start = String(Date.now() + 1500);
  const kids = Array.from({ length: 6 }, () =>
    new Promise((ok) => {
      const c = spawn(process.execPath, ["--input-type=module", "-e", script, start]);
      let o = "";
      c.stdout.on("data", (d) => (o += d));
      c.on("close", () => ok(o));
    }));
  return Promise.all(kids).then((outs) => {
    assert.equal(outs.filter((o) => o === "won").length, 1, outs.join(","));
    assert.equal(readRecord(rec).filter((e) => e.event === "claim").length, 1);
  });
});

// ---------- the real transport and CI ----------

test("the real transport refuses without --send-test and an SSM or Bitwarden credential", () => {
  assert.throws(() => makeRealTransport({ sendTest: false, credential: { source: "ssm" } }), RefusedError);
  assert.throws(() => makeRealTransport({ sendTest: true }), RefusedError);
  assert.throws(() => makeRealTransport({ sendTest: true, credential: { source: "env" } }), RefusedError);
});

test("the real transport goes only to the module pin: a caller's url and pin cannot steer it", async () => {
  const t = makeRealTransport({ sendTest: true, credential: { source: "ssm" } });
  const rec = freshRecord();
  await assert.rejects(post(t, rec), /only to the URL pinned/);
  assert.deepEqual(readRecord(rec), [], "refused before the claim");
  await assert.rejects(t({ url: "https://tdl.example-lab.fema.gov:443/cap/post", body: "", redirect: "manual" }), /real transport refused/);
});

test("the real transport refuses a proxy in process.env, whatever env the caller passed", async () => {
  const saved = process.env.HTTPS_PROXY;
  process.env.HTTPS_PROXY = "http://proxy:3128";
  try {
    assert.throws(() => makeRealTransport({ sendTest: true, credential: { source: "ssm" } }), /proxy/);
  } finally {
    if (saved === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = saved;
  }
  const t = makeRealTransport({ sendTest: true, credential: { source: "ssm" } });
  process.env.GLOBAL_AGENT_HTTPS_PROXY = "http://proxy:3128";
  try {
    await assert.rejects(t({ url: TDL, body: "", redirect: "manual" }), /proxy/);
  } finally {
    delete process.env.GLOBAL_AGENT_HTTPS_PROXY;
  }
});

test("no package script runs the client", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
  for (const [name, cmd] of Object.entries(pkg.scripts ?? {})) assert.doesNotMatch(cmd, /tdl-client/, name);
});

test("no workflow references the client or an IPAWS certificate secret", () => {
  const dir = new URL("../.github/workflows/", import.meta.url);
  for (const f of readdirSync(dir)) {
    const text = readFileSync(new URL(f, dir), "utf8");
    assert.doesNotMatch(text, /tdl-client|ipaws-test\/|\btdl\b|\.jks|IPAWS_\w*(CERT|KEY|PASS|JKS|TDL)/i, f);
    assert.doesNotMatch(text, /\/signlo\/three-senses\//, `${f} reads no three-senses SSM parameter`);
  }
});

test("the test path is not published in the npm package", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
  assert.ok(!pkg.files.some((f) => f.startsWith("ipaws-test")));
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), [], "zero runtime dependencies");
});
