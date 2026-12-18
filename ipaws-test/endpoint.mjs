// The one place that decides where a test message may go.
//
// A URL is allowed only when ALL of these hold:
//   - https, port 443 (explicit or default), no userinfo, no query, no fragment;
//   - the host is a FEMA test lab host: tdl.<...>.fema.gov. Production and
//     public-feed hosts (apps.fema.gov, apps.integration.fema.gov, ...) never
//     match it, so they are refused even when pinned; no separate deny list is
//     kept, since one could never fire;
//   - the SHA-256 of its canonical form (https://host:443/path) equals the pin.
//
// PINNED_TDL_SHA256 and TDL_CAP_URL are null: FEMA has not confirmed the TDL
// CAP post URL (the Interface Design Guidance was never received), so EVERY
// send is refused today. They change only by a reviewed commit that cites
// FEMA's written confirmation; there is no flag, environment variable or
// config file that overrides them.

import { createHash } from "node:crypto";

export const TDL_CAP_URL = null;
export const PINNED_TDL_SHA256 = null;

const TDL_HOST = /^tdl\.([a-z0-9-]+\.)*fema\.gov$/;

export function canonicalUrl(u) {
  return `https://${u.hostname}:443${u.pathname}`;
}

export function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Returns { ok: true, canonical } or { ok: false, reason }. */
export function checkEndpoint(url, pin = PINNED_TDL_SHA256) {
  if (typeof url !== "string" || url === "") return { ok: false, reason: "no TDL URL confirmed by FEMA" };
  let u;
  try {
    u = new URL(url);
  } catch {
    return { ok: false, reason: "not a URL" };
  }
  if (u.protocol !== "https:") return { ok: false, reason: "https only" };
  if (u.username || u.password) return { ok: false, reason: "userinfo refused" };
  if (u.search || url.includes("?")) return { ok: false, reason: "query refused" };
  if (u.hash || url.includes("#")) return { ok: false, reason: "fragment refused" };
  if (u.port !== "" && u.port !== "443") return { ok: false, reason: "port 443 only" };
  const host = u.hostname.toLowerCase();
  if (!TDL_HOST.test(host)) return { ok: false, reason: "not a FEMA test lab (tdl.*.fema.gov) host" };
  if (typeof pin !== "string" || !/^[0-9a-f]{64}$/.test(pin))
    return { ok: false, reason: "no pinned TDL endpoint: FEMA has not confirmed the URL" };
  const canonical = canonicalUrl(u);
  if (sha256(canonical) !== pin) return { ok: false, reason: "URL does not match the pinned TDL endpoint" };
  return { ok: true, canonical };
}
