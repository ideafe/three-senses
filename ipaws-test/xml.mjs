// A small, strict XML reader for the IPAWS test path (no dependency: the
// package keeps its zero-runtime-dependency promise, and nothing here ships).
//
// It reads exactly what a CAP 1.2 alert needs and refuses everything else
// loudly: a DOCTYPE or ENTITY declaration (no DTD, so no entity expansion),
// an unknown entity, an unclosed or mismatched tag, a duplicate attribute,
// and any content after the root element. A refusal throws XmlError.
//
// Output: { name, ns, local, attrs, children, text } per element, where ns
// is the resolved namespace URI and text is the concatenated character data.

export class XmlError extends Error {}

// Sticky: read at an offset, so no slice is copied per tag (linear time).
const NAME = /[A-Za-z_][\w.\-]*(?::[A-Za-z_][\w.\-]*)?/y;
// XML whitespace only: \s would also take U+000B, U+000C and NBSP.
const XML_WS = /[ \t\r\n]/;
export const MAX_DEPTH = 64;
const ENTITIES = Object.assign(Object.create(null), { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" });

// Anything outside the XML 1.0 Char range, written raw.
const NOT_CHAR = /[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;

function decode(raw, where) {
  if (NOT_CHAR.test(raw)) throw new XmlError(`character outside XML 1.0 Char in ${where}`);
  return raw.replace(/&([^;&\s]*);?/g, (m, body) => {
    if (!m.endsWith(";")) throw new XmlError(`bare & in ${where}`);
    if (Object.hasOwn(ENTITIES, body)) return ENTITIES[body];
    const num = /^#(\d+)$/.exec(body) ?? /^#x([0-9a-fA-F]+)$/.exec(body);
    if (num) {
      const code = parseInt(num[1], body[1] === "x" ? 16 : 10);
      // XML 1.0 Char: tab, LF, CR, then 0x20 up, no surrogates, no FFFE or FFFF.
      const isChar = code === 0x9 || code === 0xa || code === 0xd || (code >= 0x20 && code <= 0xd7ff) ||
        (code >= 0xe000 && code <= 0xfffd) || (code >= 0x10000 && code <= 0x10ffff);
      if (!isChar) throw new XmlError(`bad character reference &${body};`);
      return String.fromCodePoint(code);
    }
    throw new XmlError(`unknown entity &${body}; in ${where}`);
  });
}

export function parseXml(source) {
  if (typeof source !== "string") throw new XmlError("XML input must be a string");
  let i = 0;
  const s = source.replace(/^﻿/, "");
  const skipWs = () => {
    while (i < s.length && XML_WS.test(s[i])) i++;
  };
  const skipMisc = () => {
    for (;;) {
      skipWs();
      if (s.startsWith("<!--", i)) {
        const end = s.indexOf("-->", i + 4);
        if (end < 0) throw new XmlError("unclosed comment");
        if (NOT_CHAR.test(s.slice(i + 4, end))) throw new XmlError("character outside XML 1.0 Char in a comment");
        i = end + 3;
      } else if (s.startsWith("<?", i)) {
        const end = s.indexOf("?>", i + 2);
        if (end < 0) throw new XmlError("unclosed processing instruction");
        if (NOT_CHAR.test(s.slice(i + 2, end))) throw new XmlError("character outside XML 1.0 Char in the XML declaration");
        const target = s.slice(i + 2, end).split(/[ \t\r\n]/)[0];
        if (target !== "xml" || i !== 0) throw new XmlError(`processing instruction <?${target}> refused`);
        i = end + 2;
      } else if (s.startsWith("<!", i)) {
        throw new XmlError("DOCTYPE, ENTITY or other declarations are refused");
      } else return;
    }
  };

  const readElement = (scope, depth) => {
    if (depth > MAX_DEPTH) throw new XmlError(`elements nested deeper than ${MAX_DEPTH}`);
    if (s[i] !== "<") throw new XmlError(`expected an element at offset ${i}`);
    i++;
    NAME.lastIndex = i;
    const nm = NAME.exec(s);
    if (!nm) throw new XmlError(`bad element name at offset ${i}`);
    const name = nm[0];
    i += name.length;
    const attrs = {};
    let selfClosing = false;
    for (;;) {
      const before = i;
      skipWs();
      if (s.startsWith("/>", i)) {
        i += 2;
        selfClosing = true;
        break;
      }
      if (s[i] === ">") {
        i++;
        break;
      }
      if (i === before) throw new XmlError(`malformed tag <${name}>`);
      NAME.lastIndex = i;
      const an = NAME.exec(s);
      if (!an) throw new XmlError(`bad attribute in <${name}>`);
      i += an[0].length;
      skipWs();
      if (s[i] !== "=") throw new XmlError(`attribute ${an[0]} has no value`);
      i++;
      skipWs();
      const q = s[i];
      if (q !== '"' && q !== "'") throw new XmlError(`attribute ${an[0]} is not quoted`);
      const end = s.indexOf(q, i + 1);
      if (end < 0) throw new XmlError(`unclosed attribute ${an[0]}`);
      const raw = s.slice(i + 1, end);
      if (raw.includes("<")) throw new XmlError(`< inside attribute ${an[0]}`);
      if (an[0] in attrs) throw new XmlError(`duplicate attribute ${an[0]} in <${name}>`);
      attrs[an[0]] = decode(raw, `attribute ${an[0]}`);
      i = end + 1;
    }
    const nsScope = { ...scope };
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "xmlns") nsScope[""] = v;
      else if (k.startsWith("xmlns:")) nsScope[k.slice(6)] = v;
    }
    const colon = name.indexOf(":");
    const prefix = colon < 0 ? "" : name.slice(0, colon);
    const local = colon < 0 ? name : name.slice(colon + 1);
    if (prefix && !(prefix in nsScope)) throw new XmlError(`undeclared prefix ${prefix}: on <${name}>`);
    const el = { name, ns: nsScope[prefix] ?? "", local, attrs, children: [], text: "" };
    if (selfClosing) return el;
    for (;;) {
      if (i >= s.length) throw new XmlError(`<${name}> is never closed`);
      if (s.startsWith("</", i)) {
        const end = s.indexOf(">", i);
        if (end < 0) throw new XmlError(`unclosed end tag for <${name}>`);
        const closing = s.slice(i + 2, end).replace(/[ \t\r\n]+$/, "");
        if (closing !== name) throw new XmlError(`</${closing}> closes <${name}>`);
        i = end + 1;
        return el;
      }
      if (s.startsWith("<!--", i)) {
        const end = s.indexOf("-->", i + 4);
        if (end < 0) throw new XmlError("unclosed comment");
        if (NOT_CHAR.test(s.slice(i + 4, end))) throw new XmlError("character outside XML 1.0 Char in a comment");
        i = end + 3;
      } else if (s.startsWith("<![CDATA[", i)) {
        const end = s.indexOf("]]>", i + 9);
        if (end < 0) throw new XmlError("unclosed CDATA section");
        const cdata = s.slice(i + 9, end);
        if (NOT_CHAR.test(cdata)) throw new XmlError(`character outside XML 1.0 Char in CDATA of <${name}>`);
        el.text += cdata;
        i = end + 3;
      } else if (s.startsWith("<!", i) || s.startsWith("<?", i)) {
        throw new XmlError(`declaration or processing instruction inside <${name}> refused`);
      } else if (s[i] === "<") {
        el.children.push(readElement(nsScope, depth + 1));
      } else {
        const next = s.indexOf("<", i);
        const raw = s.slice(i, next < 0 ? s.length : next);
        if (raw.includes("]]>")) throw new XmlError(`]]> in character data of <${name}>`);
        el.text += decode(raw, `<${name}>`);
        i = next < 0 ? s.length : next;
      }
    }
  };

  skipMisc();
  const root = readElement({}, 1);
  skipMisc();
  if (i !== s.length) throw new XmlError("content after the root element");
  return root;
}
