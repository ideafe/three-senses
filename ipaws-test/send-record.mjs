// The send record: one JSON line per claim and per outcome, at a fixed path
// under the home directory (no environment variable moves it), OUTSIDE the
// checkout, so an identifier is posted to the lab at most once.
//
// - The file is created once, on purpose, with --init-record (O_EXCL, mode
//   0600). A send is refused when it is missing, unreadable, not mode 0600,
//   or inside this repository (symlinks resolved): a lost record stops sends.
//   Re-creating it after a deletion is a deliberate operator act, never a
//   side effect of a run.
// - claim() is atomic: it creates claims/<sha256(identifier)> with O_EXCL, so
//   of two racing claims of one identifier exactly one wins. It then appends
//   the claim line with fsync BEFORE the post; the outcome is appended after.
//   A crash between the two leaves a claim with no outcome, which still
//   blocks a resend.
// - Only an outcome word is written, never a FEMA response body.

import { createHash } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, realpathSync, statSync, writeSync, constants } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = realpathSync(resolve(dirname(fileURLToPath(import.meta.url)), ".."));

export class SendRecordError extends Error {}

export function defaultRecordPath(home = homedir()) {
  return join(home, ".local", "state", "three-senses-ipaws", "sent-identifiers.jsonl");
}

// The nearest existing ancestor, symlinks resolved, plus the rest of the path.
function realish(abs) {
  let dir = abs;
  const rest = [];
  for (;;) {
    try {
      return join(realpathSync(dir), ...rest);
    } catch {
      // fail-open: none, a missing part is kept literally and its parent tried
      const up = dirname(dir);
      if (up === dir) return abs;
      rest.unshift(dir.slice(up.length).replace(/^\//, ""));
      dir = up;
    }
  }
}

function refuseInsideRepo(path) {
  const abs = resolve(path);
  for (const p of [abs, realish(abs)])
    if (p === REPO_ROOT || p.startsWith(REPO_ROOT + sep))
      throw new SendRecordError("the send record must live outside the repository");
  return abs;
}

const claimsDir = (abs) => join(dirname(abs), "claims");

export function initRecord(path) {
  const abs = refuseInsideRepo(path);
  mkdirSync(dirname(abs), { recursive: true, mode: 0o700 });
  refuseInsideRepo(abs);
  let fd;
  try {
    fd = openSync(abs, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  } catch (e) {
    if (e.code === "EEXIST") throw new SendRecordError("send record already exists: it is never re-created");
    throw e;
  }
  closeSync(fd);
  mkdirSync(claimsDir(abs), { recursive: true, mode: 0o700 });
  return abs;
}

/** Read every entry; refuses a missing, unreadable or loosely-permissioned record. */
export function readRecord(path) {
  const abs = refuseInsideRepo(path);
  let st;
  try {
    st = statSync(abs);
  } catch {
    throw new SendRecordError("no send record: run --init-record once on this machine");
  }
  if (!st.isFile()) throw new SendRecordError("send record is not a regular file");
  if ((st.mode & 0o777) !== 0o600) throw new SendRecordError("send record must be mode 0600");
  let text;
  try {
    text = readFileSync(abs, "utf8");
  } catch {
    throw new SendRecordError("send record is unreadable");
  }
  const entries = [];
  for (const [n, line] of text.split("\n").entries()) {
    if (!line.trim()) continue;
    try {
      entries.push(JSON.parse(line));
    } catch {
      throw new SendRecordError(`send record line ${n + 1} is not JSON: fix it by hand, never delete it`);
    }
  }
  return entries;
}

function appendLine(abs, entry) {
  const fd = openSync(abs, constants.O_WRONLY | constants.O_APPEND);
  try {
    writeSync(fd, JSON.stringify(entry) + "\n");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function claim(path, identifier, now = new Date()) {
  const entries = readRecord(path);
  const spent = () => new SendRecordError(`identifier ${identifier} was already sent or claimed: use a new identifier`);
  if (typeof identifier !== "string" || identifier === "") throw new SendRecordError("no identifier to claim");
  if (entries.some((e) => e.identifier === identifier)) throw spent();
  const abs = resolve(path);
  const lock = join(claimsDir(abs), createHash("sha256").update(identifier, "utf8").digest("hex"));
  try {
    closeSync(openSync(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600));
  } catch (e) {
    if (e.code === "EEXIST") throw spent();
    if (e.code === "ENOENT") throw new SendRecordError("send record has no claims directory: re-run --init-record on a fresh record");
    throw e;
  }
  appendLine(abs, { event: "claim", identifier, at: now.toISOString() });
}

export function recordOutcome(path, identifier, outcome, now = new Date()) {
  readRecord(path);
  appendLine(resolve(path), { event: "outcome", identifier, outcome, at: now.toISOString() });
}
