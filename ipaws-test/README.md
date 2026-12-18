# IPAWS test path (TDL only, TEST messages only)

This folder turns a Three Senses alert into a CAP 1.2 **Test** message for
FEMA's IPAWS-OPEN Test and Development Lab (TDL), validates it offline, and
holds the only client allowed to post it. It is not part of the npm package
(`package.json` `files` leaves it out) and it adds no dependency.

The agreement it serves: a developer Memorandum of Agreement with the IPAWS
Program Management Office for the Three Senses Alert Composer, countersigned
on 2026-08-25, covering access to the IPAWS-OPEN TDL for test messages. The
agreement itself is For Official Use Only and is not reproduced here.

## What every message carries

- `<status>Test</status>`, and the word `TEST` in every headline and description.
- `BLOCKCHANNEL` parameters `CMAS`, `EAS`, `NWEM` and `PUBLIC` in every info block.
- No `CMAMtext`, `CMAMlongtext` or `EAS-ORG` parameter: the input may not
  carry `wea` or `easOrg` at all.

## Files

| File | Role |
| --- | --- |
| `xml.mjs` | strict XML reader: no DOCTYPE, no entity beyond the five XML ones |
| `validate.mjs` | CAP 1.2 content model (a hand encoding of the OASIS XSD), IPAWS essentials, the TEST guard, strict-input |
| `compose-alert.mjs` | input to validated Test message (adds the four BLOCKCHANNELs) |
| `endpoint.mjs` | the allow list: a pinned `tdl.*.fema.gov` URL only; production refused even when pinned |
| `send-record.mjs` | the send record at a fixed path under home, outside the checkout: an atomic claim, so an identifier is posted at most once |
| `tdl-client.mjs` | the CLI: dry run by default; `--send-test` runs every guard and refuses today |
| `no-network.mjs` | imported first by each test: fetch and the usual Node connection APIs throw |

## Use

```sh
npm run build                                  # the composer lives in dist/
node ipaws-test/tdl-client.mjs                 # dry run of sample-input.json
node ipaws-test/tdl-client.mjs --input my.json # dry run of your input
```

## Why `--send-test` refuses today

1. No TDL CAP post URL is pinned: FEMA has not confirmed it in writing.
   `TDL_CAP_URL` and `PINNED_TDL_SHA256` in `endpoint.mjs` change only by a
   reviewed commit that cites that confirmation. There is no flag or
   environment variable that overrides them.
2. WS-Security signing is not built: the Interface Design Guidance, which
   specifies it, has not been received.
3. BLOCKCHANNEL does not keep a message off the PUBLIC feed: FEMA describes
   that feed as carrying every alert that passes IPAWS validation, whatever
   its BLOCKCHANNEL. So a TDL test message would appear on the TDL public
   feed. Until FEMA confirms a lab session that keeps a test off that feed,
   nothing is sent.

## Rules for whoever unblocks it

- Never IPAWS production, WEA, EAS, NWEM or a public feed. TDL only.
- The CLI is never run from CI: tests pin that no workflow references this
  folder or a certificate secret and that no package script runs the client.
  CI runs only the offline tests here, with the network stubbed. Run the CLI
  from an operator machine.
- The certificate and its passwords stay in SSM and Bitwarden, are read at run
  time into `/dev/shm` with mode 600, and are shredded after. Never printed,
  never committed. Name SSM parameters by name only.
- Nothing FEMA-restricted in this public repository: no COG identifier, no
  account name, no raw FEMA response, no interface detail from the guidance.
- Run `--init-record` once per machine before the first send. The record
  sits at `~/.local/state/three-senses-ipaws/`; if it is lost, sends stop
  until an operator re-creates it on purpose.
