import "./no-network.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildTestAlert, TestAlertError } from "./compose-alert.mjs";
import { isCapDateTime, validateTestAlert, validateTestInput, REQUIRED_BLOCKCHANNELS } from "./validate.mjs";
import { parseXml, XmlError } from "./xml.mjs";

const SAMPLE = JSON.parse(readFileSync(new URL("./sample-input.json", import.meta.url)));
const input = (over = {}) => ({ ...structuredClone(SAMPLE), ...over });
const GOOD = buildTestAlert(input());
const problems = (xml, opts) => validateTestAlert(xml, opts).map((i) => `${i.path}: ${i.problem}`);
const swap = (from, to) => {
  assert.ok(GOOD.includes(from), `fixture carries ${from}`);
  return GOOD.replace(from, to);
};

// ---------- the composed sample ----------

test("the sample composes into a valid CAP 1.2 Test message", () => {
  assert.deepEqual(problems(GOOD), []);
  assert.match(GOOD, /<status>Test<\/status>/);
  for (const ch of REQUIRED_BLOCKCHANNELS)
    assert.ok(GOOD.includes(`<valueName>BLOCKCHANNEL</valueName><value>${ch}</value>`), ch);
  assert.doesNotMatch(GOOD, /CMAM|EAS-ORG/);
});

// ---------- the TEST guard ----------

for (const status of ["Actual", "Exercise", "System", "Draft"]) {
  test(`status ${status} is refused`, () => {
    assert.ok(problems(swap("<status>Test</status>", `<status>${status}</status>`)).some((p) => p.startsWith("alert/status")));
  });
}

test("a headline without the word TEST is refused", () => {
  const xml = swap("<headline>TEST tornado", "<headline>Tornado");
  assert.ok(problems(xml).some((p) => p.includes("headline") && p.includes("TEST")));
});

test("a description without the word TEST is refused", () => {
  const xml = swap(
    "TEST message from the Three Senses Alert Composer to the IPAWS test lab. This is a TEST.",
    "Message from the composer. Testing only.",
  );
  assert.ok(problems(xml).some((p) => p.includes("description")));
});

test("TEST must be a whole word: TESTING or lower case test do not count", () => {
  const xml = GOOD.replace(/<headline>[^<]*<\/headline>/, "<headline>TESTING tornado test</headline>");
  assert.ok(problems(xml).some((p) => p.includes("headline")));
});

test("TEST next to a letter of any script is not a whole word", () => {
  assert.ok(problems(swap("<headline>TEST tornado", "<headline>TEST\u00dcBUNG tornado")).some((p) => p.includes("headline")));
  assert.ok(validateTestInput(input({ description: "Tornado warning PR\u00c9TEST for the county" })).some((i) => i.path === "description"));
  assert.ok(validateTestInput(input({ headline: "TEST_1 tornado" })).some((i) => i.path === "headline"));
});

test("TEST joined by a combining mark or a format character is not a whole word", () => {
  for (const text of ["TEST\u0301IMONY of the tornado warning", "CON\u0301TEST winners announced", "TEST\u00adIMONY of the tornado", "PRO\u200dTEST march downtown"]) {
    assert.ok(validateTestInput(input({ headline: text })).some((i) => i.path === "headline"), JSON.stringify(text));
    assert.ok(validateTestInput(input({ description: text })).some((i) => i.path === "description"), JSON.stringify(text));
  }
});

test("a missing headline or description is refused", () => {
  assert.ok(problems(GOOD.replace(/<headline>[^<]*<\/headline>\n/, "")).some((p) => p.includes("headline")));
  assert.ok(problems(GOOD.replace(/<description>[^<]*<\/description>\n/, "")).some((p) => p.includes("description")));
});

// ---------- routing: every public channel blocked ----------

for (const ch of REQUIRED_BLOCKCHANNELS) {
  test(`a missing BLOCKCHANNEL ${ch} is refused`, () => {
    const xml = swap(`<parameter><valueName>BLOCKCHANNEL</valueName><value>${ch}</value></parameter>\n`, "");
    assert.ok(problems(xml).some((p) => p.includes(`BLOCKCHANNEL ${ch} missing`)));
  });
}

for (const name of ["CMAMtext", "CMAMlongtext", "EAS-ORG"]) {
  test(`a ${name} parameter is refused in the alert`, () => {
    const xml = swap(
      "<parameter><valueName>ideafe:threeSenses:family</valueName>",
      `<parameter><valueName>${name}</valueName><value>x</value></parameter>\n    <parameter><valueName>ideafe:threeSenses:family</valueName>`,
    );
    assert.ok(problems(xml).some((p) => p.includes(name)));
  });
}

test("every info block is checked, not only the first", () => {
  const info = GOOD.slice(GOOD.indexOf("  <info>"), GOOD.indexOf("</alert>"));
  const second = info.replace(`<parameter><valueName>BLOCKCHANNEL</valueName><value>NWEM</value></parameter>\n`, "");
  const xml = GOOD.replace("</alert>", second + "</alert>");
  assert.deepEqual(problems(xml), ["alert/info[2]/parameter: BLOCKCHANNEL NWEM missing"]);
});

// ---------- strict mode: ideafe:threeSenses names ----------

test("strict mode refuses an unknown or duplicate ideafe:threeSenses parameter", () => {
  const extra = (name) =>
    swap(
      "<parameter><valueName>ideafe:threeSenses:family</valueName>",
      `<parameter><valueName>${name}</valueName><value>x</value></parameter>\n    <parameter><valueName>ideafe:threeSenses:family</valueName>`,
    );
  assert.ok(problems(extra("ideafe:threeSenses:mood")).some((p) => p.includes("unknown key")));
  assert.ok(problems(extra("ideafe:threeSenses:family")).some((p) => p.includes("duplicate")));
  assert.deepEqual(problems(extra("ideafe:threeSenses:mood"), { strict: false }), []);
});

// ---------- the CAP 1.2 schema content model ----------

test("elements out of XSD order are refused", () => {
  const xml = swap("<status>Test</status>\n  <msgType>Alert</msgType>", "<msgType>Alert</msgType>\n  <status>Test</status>");
  assert.ok(problems(xml).some((p) => p.includes("unexpected element") || p.includes("required")));
});

test("an element over its XSD maxOccurs is refused", () => {
  assert.ok(problems(swap("<scope>Public</scope>", "<scope>Public</scope>\n  <scope>Public</scope>")).some((p) => p.includes("at most 1")));
});

test("bad enumerations and dateTimes are refused", () => {
  assert.ok(problems(swap("<urgency>Immediate</urgency>", "<urgency>Now</urgency>")).some((p) => p.includes("urgency")));
  assert.ok(problems(swap("<category>Met</category>", "<category>Weather</category>")).some((p) => p.includes("category")));
  assert.ok(problems(swap("<sent>2026-12-18T12:00:00-00:00</sent>", "<sent>2026-12-18T12:00:00Z</sent>")).some((p) => p.includes("sent")));
  assert.ok(problems(swap("<identifier>IDE-TDL-TEST-0001</identifier>", "<identifier>IDE TEST</identifier>")).some((p) => p.includes("identifier")));
});

test("dateTimes out of calendar or clock range are refused", () => {
  assert.equal(isCapDateTime("2026-12-18T12:00:00-00:00"), true);
  assert.equal(isCapDateTime("2028-02-29T23:59:59+14:00"), true, "leap day");
  assert.equal(isCapDateTime("2000-02-29T00:00:00-00:00"), true, "a 400 year is leap");
  assert.equal(isCapDateTime("0004-02-29T00:00:00-00:00"), true, "year 4 is leap");
  assert.equal(isCapDateTime("2100-02-29T00:00:00-00:00"), false, "a 100 year is not leap");
  for (const t of ["2026-13-01T00:00:00-00:00", "2026-00-10T00:00:00-00:00", "2026-02-30T00:00:00-00:00", "2027-02-29T00:00:00-00:00",
    "2026-12-18T24:00:00-00:00", "2026-12-18T12:60:00-00:00", "2026-12-18T12:00:60-00:00", "2026-12-18T12:00:00+15:00", "2026-12-18T12:00:00+05:60", "2026-12-18T12:00:00+14:01", "2026-12-18T12:00:00-14:59", "0000-01-01T00:00:00-00:00", ""])
    assert.equal(isCapDateTime(t), false, t);
  assert.ok(problems(swap("<sent>2026-12-18T12:00:00-00:00</sent>", "<sent>2026-02-30T12:00:00-00:00</sent>")).some((p) => p.includes("sent")));
});

test("whitespace around status, BLOCKCHANNEL or enum values is refused, not trimmed", () => {
  assert.ok(problems(swap("<status>Test</status>", "<status> Test </status>")).some((p) => p.startsWith("alert/status")));
  assert.ok(problems(swap("<value>CMAS</value>", "<value> CMAS </value>")).some((p) => p.includes("CMAS")));
  assert.ok(problems(swap("<urgency>Immediate</urgency>", "<urgency>Immediate </urgency>")).some((p) => p.includes("urgency")));
});

test("attributes other than namespace declarations, root text and a bad language are refused", () => {
  assert.ok(problems(swap("<status>Test</status>", '<status x="1">Test</status>')).some((p) => p.includes("attribute")));
  assert.ok(problems(swap('<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">', '<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2" id="a">')).some((p) => p.includes("attribute")));
  assert.ok(problems(swap("<status>Test</status>", "loose text<status>Test</status>")).some((p) => p.includes("text")));
  assert.ok(problems(swap("<language>en-US</language>", "<language>en_US</language>")).some((p) => p.includes("language")));
  assert.deepEqual(problems(swap('<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">', '<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2" xmlns:x="urn:x">')), []);
});

test("element names and entities that shadow Object.prototype are refused, never thrown", () => {
  for (const name of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
    const xml = swap("<instruction>", `<${name}>x</${name}><instruction>`);
    let out;
    assert.doesNotThrow(() => (out = problems(xml)), name);
    assert.ok(out.length > 0, name);
  }
  assert.throws(() => parseXml("<a>&toString;</a>"), XmlError);
  assert.throws(() => parseXml("<a>&__proto__;</a>"), XmlError);
  for (const ref of ["&#0;", "&#1;", "&#x1F;", "&#xD800;", "&#xFFFE;", "&#x110000;"]) assert.throws(() => parseXml(`<a>${ref}</a>`), XmlError, ref);
  assert.equal(parseXml("<a>&#9;&#x20;&#xFFFD;&#x10FFFF;</a>").text, "\t \ufffd\u{10ffff}");
  assert.ok(validateTestInput(input({ toString: "x" })).some((i) => i.path === "toString" && !/function/.test(i.problem)));
});

test("the CAP namespace is required, and an unknown element is refused", () => {
  assert.ok(problems(GOOD.replace('xmlns="urn:oasis:names:tc:emergency:cap:1.2"', 'xmlns="urn:oasis:names:tc:emergency:cap:1.1"')).length > 0);
  assert.ok(problems(swap("<scope>Public</scope>", "<scope>Public</scope>\n  <colour>red</colour>")).some((p) => p.includes("colour")));
});

test("one trailing XML signature is allowed, two are not", () => {
  const sig = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>';
  assert.deepEqual(problems(GOOD.replace("</alert>", `${sig}\n</alert>`)), []);
  assert.ok(problems(GOOD.replace("</alert>", `${sig}${sig}\n</alert>`)).length > 0);
});

test("IPAWS essentials: code, expires, SAME eventCode and geocode", () => {
  assert.ok(problems(swap("<code>IPAWSv1.0</code>", "")).some((p) => p.includes("IPAWSv1.0")));
  assert.ok(problems(GOOD.replace(/<expires>[^<]*<\/expires>\n/, "")).some((p) => p.includes("expires")));
  assert.ok(problems(swap("<value>TOR</value>", "<value>TORN</value>")).some((p) => p.includes("eventCode")));
  assert.ok(problems(swap("<value>040109</value>", "<value>40109</value>")).some((p) => p.includes("geocode")));
});

// ---------- the XML reader ----------

test("the XML reader refuses DOCTYPE, entities and malformed input", () => {
  for (const bad of [
    '<!DOCTYPE alert [<!ENTITY x "y">]><alert/>',
    "<alert>&x;</alert>",
    "<alert><a></b></alert>",
    "<alert>",
    "<alert/><alert/>",
    '<alert a="1" a="2"/>',
    "<p:alert/>",
    "<a>\u0000</a>",
    "<a>\u0001</a>",
    "<a>\ufffe</a>",
    "<a>a]]>b</a>",
    "<a x='\u0001'/>",
    "<a><![CDATA[\u0001]]></a>",
    "<a><!--\u0001--></a>",
    "<!--\u0001--><a/>",
    "<?xml version='1.0\u0001'?><a/>",
    "<a\f/>",
    "\f<a/>",
    "<a\u000bx='1'/>",
    "<a></a\f>",
    "<?xml version='1.0'?>\f<a/>",
    "<a\u00a0x='1'/>",
  ])
    assert.throws(() => parseXml(bad), XmlError, bad);
  assert.equal(parseXml("<a>&lt;&#65;&#x42;<![CDATA[<c>]]></a>").text, "<AB<c>");
  assert.equal(parseXml("<a>\t\n\u{1F600}]]&gt;</a>").text, "\t\n\u{1F600}]]>");
  assert.equal(parseXml("<a\r\n x='1'\t></a \n>").attrs.x, "1");
  assert.equal(parseXml("<a>".repeat(64) + "</a>".repeat(64)).local, "a");
  assert.throws(() => parseXml("<a>".repeat(65) + "</a>".repeat(65)), XmlError, "depth 65");
  assert.throws(() => parseXml("<a>".repeat(20000)), XmlError, "deep nesting is an XmlError, not a RangeError");
  assert.equal(problems("<alert").length, 1);
  assert.match(problems("<alert")[0], /^xml: /);
});

// ---------- strict-input on the compose input ----------

test("strict-input refuses an unknown key at the top level, in area and in a parameter", () => {
  const p = (x) => validateTestInput(x).map((i) => i.path);
  assert.deepEqual(p(input({ colour: "red" })), ["colour"]);
  assert.deepEqual(p(input({ area: { ...SAMPLE.area, radius: 3 } })), ["area.radius"]);
  assert.deepEqual(p(input({ parameters: [{ valueName: "a", value: "b", extra: 1 }] })), ["parameters[0].extra"]);
  assert.deepEqual(p(input()), []);
});

test("the input may not carry WEA texts, EAS-ORG, BLOCKCHANNEL or composer-owned names", () => {
  const p = (x) => validateTestInput(x).map((i) => i.path);
  assert.deepEqual(p(input({ wea: { shortEn: "x" } })), ["wea"]);
  assert.deepEqual(p(input({ easOrg: "WXR" })), ["easOrg"]);
  for (const valueName of ["BLOCKCHANNEL", "CMAMtext", "cmamlongtext", "EAS-ORG", "ideafe:threeSenses:family"])
    assert.deepEqual(p(input({ parameters: [{ valueName, value: "x" }] })), ["parameters[0]"], valueName);
  assert.deepEqual(p(input({ status: "Actual" })), ["status"]);
  assert.deepEqual(p(input({ headline: "Tornado warning" })), ["headline"]);
});

test("buildTestAlert throws on a refused input and never returns half a message", () => {
  assert.throws(() => buildTestAlert(input({ status: "Actual" })), TestAlertError);
  assert.throws(() => buildTestAlert(input({ wea: { shortEn: "x" } })), TestAlertError);
});
