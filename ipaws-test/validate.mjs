// Offline validation for the IPAWS TEST path. Nothing here touches the
// network or a secret.
//
// validateTestAlert(xml) checks, in order:
//   1. the CAP 1.2 schema content model (OASIS CAP-v1.2 XSD), encoded below
//      as element sequences with cardinality, enumerations and the dateTime
//      pattern. It is a hand encoding of the XSD, not an XSD engine: no
//      xmllint or schema library is used (zero dependencies), so the tests
//      pin each rule it encodes.
//   2. the IPAWS profile essentials a TDL message needs: scope Public, code
//      IPAWSv1.0, at least one info, expires, exactly one SAME eventCode, a
//      SAME geocode in every area.
//   3. the TEST guard: status Test; a headline and a description in every
//      info, each carrying the word TEST; BLOCKCHANNEL CMAS, EAS, NWEM and
//      PUBLIC in every info; no CMAMtext, CMAMlongtext or EAS-ORG parameter.
//   4. strict mode (default): any ideafe:threeSenses:* parameter other than
//      family and version, or either one twice, is refused.
//
// validateTestInput(input) is the strict-input check on the compose input:
// an unknown key is refused rather than silently dropped.
//
// Both return a list of { path, problem }; an empty list means valid.

import { parseXml, XmlError } from "./xml.mjs";

export const CAP_NS = "urn:oasis:names:tc:emergency:cap:1.2";
export const DSIG_NS = "http://www.w3.org/2000/09/xmldsig#";

export const REQUIRED_BLOCKCHANNELS = Object.freeze(["CMAS", "EAS", "NWEM", "PUBLIC"]);
export const KNOWN_THREE_SENSES_PARAMS = Object.freeze([
  "ideafe:threeSenses:family",
  "ideafe:threeSenses:version",
]);

const ENUM = {
  status: ["Actual", "Exercise", "System", "Test", "Draft"],
  msgType: ["Alert", "Update", "Cancel", "Ack", "Error"],
  scope: ["Public", "Restricted", "Private"],
  category: ["Geo", "Met", "Safety", "Security", "Rescue", "Fire", "Health", "Env", "Transport", "Infra", "CBRNE", "Other"],
  responseType: ["Shelter", "Evacuate", "Prepare", "Execute", "Avoid", "Monitor", "Assess", "AllClear", "None"],
  urgency: ["Immediate", "Expected", "Future", "Past", "Unknown"],
  severity: ["Extreme", "Severe", "Moderate", "Minor", "Unknown"],
  certainty: ["Observed", "Likely", "Possible", "Unlikely", "Unknown"],
};

// CAP 1.2 XSD: xs:dateTime restricted to a numeric offset (no Z).
const DATETIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})[-+](\d{2}):(\d{2})$/;
// xs:language.
const LANGUAGE = /^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})*$/;

/** A CAP dateTime with every field in range (the calendar day included). */
export function isCapDateTime(t) {
  const m = DATETIME.exec(t);
  if (!m) return false;
  const [y, mo, d, h, mi, se, oh, om] = m.slice(1).map(Number);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  const offsetOk = om <= 59 && (oh < 14 || (oh === 14 && om === 0));
  return y >= 1 && mo >= 1 && mo <= 12 && d >= 1 && d <= days && h <= 23 && mi <= 59 && se <= 59 && offsetOk;
}

// "TEST" as a whole word: no letter, combining mark, digit, format character
// (soft hyphen, zero-width joiner) or underscore of any script either side,
// so TEST\u0301IMONY or PRO\u200dTEST never count.
export const TEST_WORD = /(?<![\p{L}\p{M}\p{N}\p{Cf}_])TEST(?![\p{L}\p{M}\p{N}\p{Cf}_])/u;
// CAP 1.2 section 3.2.1: identifier and sender carry no space, comma or < or &.
const NO_SPACE_COMMA = /^[^\s,<&]+$/;

const U = Infinity;
// [local name, min, max]; children must appear in this order.
const MODEL = Object.assign(Object.create(null), {
  alert: [
    ["identifier", 1, 1], ["sender", 1, 1], ["sent", 1, 1], ["status", 1, 1],
    ["msgType", 1, 1], ["source", 0, 1], ["scope", 1, 1], ["restriction", 0, 1],
    ["addresses", 0, 1], ["code", 0, U], ["note", 0, 1], ["references", 0, 1],
    ["incidents", 0, 1], ["info", 0, U],
  ],
  info: [
    ["language", 0, 1], ["category", 1, U], ["event", 1, 1], ["responseType", 0, U],
    ["urgency", 1, 1], ["severity", 1, 1], ["certainty", 1, 1], ["audience", 0, 1],
    ["eventCode", 0, U], ["effective", 0, 1], ["onset", 0, 1], ["expires", 0, 1],
    ["senderName", 0, 1], ["headline", 0, 1], ["description", 0, 1],
    ["instruction", 0, 1], ["web", 0, 1], ["contact", 0, 1], ["parameter", 0, U],
    ["resource", 0, U], ["area", 0, U],
  ],
  resource: [
    ["resourceDesc", 1, 1], ["mimeType", 1, 1], ["size", 0, 1], ["uri", 0, 1],
    ["derefUri", 0, 1], ["digest", 0, 1],
  ],
  area: [
    ["areaDesc", 1, 1], ["polygon", 0, U], ["circle", 0, U], ["geocode", 0, U],
    ["altitude", 0, 1], ["ceiling", 0, 1],
  ],
  eventCode: [["valueName", 1, 1], ["value", 1, 1]],
  parameter: [["valueName", 1, 1], ["value", 1, 1]],
  geocode: [["valueName", 1, 1], ["value", 1, 1]],
});

const issue = (path, problem) => ({ path, problem });

// CAP elements carry no attribute; only namespace declarations are allowed.
function checkAttributes(el, path, issues) {
  for (const a of Object.keys(el.attrs))
    if (a !== "xmlns" && !a.startsWith("xmlns:")) issues.push(issue(`${path}/@${a}`, "attribute refused on a CAP element"));
}

/** Check one element's children against MODEL (order and cardinality). */
function checkSequence(el, path, issues) {
  const model = MODEL[el.local];
  const kids = el.children;
  let k = 0;
  for (const [name, min, max] of model) {
    let n = 0;
    while (k < kids.length && kids[k].ns === CAP_NS && kids[k].local === name) {
      n++;
      k++;
    }
    if (n < min) issues.push(issue(`${path}/${name}`, `required (${min}), found ${n}`));
    if (n > max) issues.push(issue(`${path}/${name}`, `at most ${max}, found ${n}`));
  }
  // The XSD lets <alert> end with elements of another namespace
  // (xs:any namespace="##other"): only one XML signature is accepted here.
  if (el.local === "alert") {
    let sigs = 0;
    while (k < kids.length && kids[k].ns === DSIG_NS && kids[k].local === "Signature") {
      sigs++;
      k++;
    }
    if (sigs > 1) issues.push(issue(`${path}/ds:Signature`, "at most one signature"));
  }
  if (k < kids.length) {
    const bad = kids[k];
    issues.push(issue(`${path}/${bad.name}`, "unexpected element (wrong name, namespace or order)"));
  }
  for (const kid of kids) {
    if (kid.ns !== CAP_NS) continue;
    const kp = `${path}/${kid.local}`;
    checkAttributes(kid, kp, issues);
    if (MODEL[kid.local]) {
      if (kid.text.trim()) issues.push(issue(kp, "complex element carries text"));
      checkSequence(kid, kp, issues);
    } else if (kid.children.length) {
      issues.push(issue(kp, "simple element carries child elements"));
    }
  }
}

// Untrimmed: xs:string keeps whitespace, so " Test " is not the enumeration
// value Test and " CMAS " blocks nothing at an exact-matching receiver.
const childText = (el, local) =>
  el.children.filter((c) => c.ns === CAP_NS && c.local === local).map((c) => c.text);
const pairs = (el, local) =>
  el.children
    .filter((c) => c.ns === CAP_NS && c.local === local)
    .map((c) => ({ valueName: childText(c, "valueName")[0] ?? "", value: childText(c, "value")[0] ?? "" }));

function checkSimpleTypes(alert, issues) {
  const one = (el, local, path, rule) => {
    for (const t of childText(el, local)) rule(t, `${path}/${local}`);
  };
  const inEnum = (name) => (t, p) => {
    if (!ENUM[name].includes(t)) issues.push(issue(p, `"${t}" is not a CAP ${name}`));
  };
  const dateTime = (t, p) => {
    if (!isCapDateTime(t)) issues.push(issue(p, `"${t}" is not a CAP dateTime (numeric offset required)`));
  };
  const noSpace = (t, p) => {
    if (!NO_SPACE_COMMA.test(t)) issues.push(issue(p, "must be non-empty with no space or comma"));
  };
  one(alert, "identifier", "alert", noSpace);
  one(alert, "sender", "alert", noSpace);
  one(alert, "sent", "alert", dateTime);
  for (const name of ["status", "msgType", "scope"]) one(alert, name, "alert", inEnum(name));
  alert.children
    .filter((c) => c.ns === CAP_NS && c.local === "info")
    .forEach((info, n) => {
      const p = `alert/info[${n + 1}]`;
      for (const name of ["category", "responseType", "urgency", "severity", "certainty"])
        one(info, name, p, inEnum(name));
      for (const name of ["effective", "onset", "expires"]) one(info, name, p, dateTime);
      one(info, "language", p, (t, lp) => {
        if (!LANGUAGE.test(t)) issues.push(issue(lp, `"${t}" is not an xs:language`));
      });
    });
}

function checkIpawsEssentials(alert, issues) {
  if (childText(alert, "scope")[0] !== "Public")
    issues.push(issue("alert/scope", "IPAWS requires Public"));
  if (!childText(alert, "code").includes("IPAWSv1.0"))
    issues.push(issue("alert/code", "IPAWS requires <code>IPAWSv1.0</code>"));
  const infos = alert.children.filter((c) => c.ns === CAP_NS && c.local === "info");
  if (infos.length === 0) issues.push(issue("alert/info", "IPAWS requires at least one info"));
  infos.forEach((info, n) => {
    const p = `alert/info[${n + 1}]`;
    if (childText(info, "expires").length === 0) issues.push(issue(`${p}/expires`, "IPAWS requires expires"));
    const same = pairs(info, "eventCode").filter((e) => e.valueName === "SAME");
    if (same.length !== 1 || !/^[A-Z]{3}$/.test(same[0].value))
      issues.push(issue(`${p}/eventCode`, "IPAWS requires exactly one three-letter SAME eventCode"));
    const areas = info.children.filter((c) => c.ns === CAP_NS && c.local === "area");
    if (areas.length === 0) issues.push(issue(`${p}/area`, "at least one area required"));
    areas.forEach((area, a) => {
      const geo = pairs(area, "geocode").filter((g) => g.valueName === "SAME");
      if (geo.length === 0 || geo.some((g) => !/^\d{6}$/.test(g.value)))
        issues.push(issue(`${p}/area[${a + 1}]/geocode`, "IPAWS requires six-digit SAME geocodes"));
    });
  });
}

function checkTestGuard(alert, issues, strict) {
  if (childText(alert, "status")[0] !== "Test")
    issues.push(issue("alert/status", "the IPAWS test path sends <status>Test</status> only"));
  const infos = alert.children.filter((c) => c.ns === CAP_NS && c.local === "info");
  infos.forEach((info, n) => {
    const p = `alert/info[${n + 1}]`;
    for (const field of ["headline", "description"]) {
      const t = childText(info, field)[0];
      if (t === undefined) issues.push(issue(`${p}/${field}`, "required on the test path"));
      else if (!TEST_WORD.test(t)) issues.push(issue(`${p}/${field}`, 'must carry the word "TEST"'));
    }
    const params = pairs(info, "parameter");
    const blocked = new Set(params.filter((q) => q.valueName === "BLOCKCHANNEL").map((q) => q.value));
    for (const ch of REQUIRED_BLOCKCHANNELS)
      if (!blocked.has(ch)) issues.push(issue(`${p}/parameter`, `BLOCKCHANNEL ${ch} missing`));
    for (const q of params) {
      const name = q.valueName.trim();
      if (/^CMAM/i.test(name) || /^EAS-ORG$/i.test(name))
        issues.push(issue(`${p}/parameter`, `${q.valueName} is a public-channel parameter and is refused`));
    }
    if (strict) {
      const seen = new Set();
      for (const q of params) {
        if (!q.valueName.startsWith("ideafe:threeSenses:")) continue;
        if (!KNOWN_THREE_SENSES_PARAMS.includes(q.valueName))
          issues.push(issue(`${p}/parameter`, `unknown key ${q.valueName}`));
        else if (seen.has(q.valueName)) issues.push(issue(`${p}/parameter`, `duplicate ${q.valueName}`));
        seen.add(q.valueName);
      }
    }
  });
}

/** Validate a composed alert for the TDL test path. */
export function validateTestAlert(xml, { strict = true } = {}) {
  let root;
  try {
    root = parseXml(xml);
  } catch (e) {
    if (e instanceof XmlError) return [issue("xml", e.message)];
    throw e;
  }
  if (root.local !== "alert" || root.ns !== CAP_NS)
    return [issue("alert", `root must be <alert> in ${CAP_NS}`)];
  const issues = [];
  checkAttributes(root, "alert", issues);
  if (root.text.trim()) issues.push(issue("alert", "complex element carries text"));
  checkSequence(root, "alert", issues);
  checkSimpleTypes(root, issues);
  checkIpawsEssentials(root, issues);
  checkTestGuard(root, issues, strict);
  return issues;
}

const INPUT_KEYS = new Set([
  "identifier", "sender", "sent", "status", "msgType", "references", "category",
  "event", "sameCode", "urgency", "severity", "certainty", "expires", "senderName",
  "headline", "description", "instruction", "web", "language", "area",
  "parameters", "family", "attachAslTemplate",
]);
const AREA_KEYS = new Set(["areaDesc", "polygons", "circles", "sameGeocodes"]);
const PARAM_KEYS = new Set(["valueName", "value"]);
// Keys the composer accepts but the test path refuses: each feeds a public
// distribution channel (WEA texts, the EAS originator).
const REFUSED_KEYS = Object.assign(Object.create(null), { wea: "WEA texts feed CMAS", easOrg: "EAS-ORG feeds EAS" });

/** Strict-input check on the compose input before anything is composed. */
export function validateTestInput(input, { strict = true } = {}) {
  const issues = [];
  if (input === null || typeof input !== "object" || Array.isArray(input))
    return [issue("input", "must be an object")];
  for (const key of Object.keys(input)) {
    if (key in REFUSED_KEYS) issues.push(issue(key, `refused on the test path: ${REFUSED_KEYS[key]}`));
    else if (strict && !INPUT_KEYS.has(key)) issues.push(issue(key, "unknown key"));
  }
  if (input.status !== "Test") issues.push(issue("status", 'must be "Test"'));
  for (const field of ["headline", "description"]) {
    if (typeof input[field] !== "string" || !TEST_WORD.test(input[field]))
      issues.push(issue(field, 'required, and must carry the word "TEST"'));
  }
  if (input.area && typeof input.area === "object" && strict) {
    for (const key of Object.keys(input.area))
      if (!AREA_KEYS.has(key)) issues.push(issue(`area.${key}`, "unknown key"));
  }
  if (input.parameters !== undefined && !Array.isArray(input.parameters))
    issues.push(issue("parameters", "must be a list"));
  for (const [n, q] of (Array.isArray(input.parameters) ? input.parameters : []).entries()) {
    if (q === null || typeof q !== "object") {
      issues.push(issue(`parameters[${n}]`, "must be an object"));
      continue;
    }
    if (strict)
      for (const key of Object.keys(q))
        if (!PARAM_KEYS.has(key)) issues.push(issue(`parameters[${n}].${key}`, "unknown key"));
    const name = String(q.valueName ?? "");
    if (name === "BLOCKCHANNEL") issues.push(issue(`parameters[${n}]`, "BLOCKCHANNEL is added by the test path itself"));
    else if (/^CMAM/i.test(name) || /^EAS-ORG$/i.test(name))
      issues.push(issue(`parameters[${n}]`, `${name} is a public-channel parameter and is refused`));
    else if (name.startsWith("ideafe:threeSenses:"))
      issues.push(issue(`parameters[${n}]`, `${name} is written by the composer, not the input`));
  }
  return issues;
}
