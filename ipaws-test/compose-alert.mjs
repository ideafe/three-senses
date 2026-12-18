// Three Senses input -> CAP 1.2 Test message for FEMA's IPAWS test lab.
//
// The input is checked strictly first (validate.mjs validateTestInput), the
// four BLOCKCHANNEL parameters are added, the package composer writes the
// XML, and the result is validated offline before it is returned. Any
// problem throws; nothing is half-built.

import { composeCap } from "../dist/compose.js";
import { REQUIRED_BLOCKCHANNELS, validateTestAlert, validateTestInput } from "./validate.mjs";

export class TestAlertError extends Error {
  constructor(stage, issues) {
    super(`${stage}: ${issues.map((i) => `${i.path}: ${i.problem}`).join("; ")}`);
    this.stage = stage;
    this.issues = issues;
  }
}

export function buildTestAlert(input, { strict = true } = {}) {
  const inputIssues = validateTestInput(input, { strict });
  if (inputIssues.length) throw new TestAlertError("input refused", inputIssues);
  const parameters = [
    ...(input.parameters ?? []),
    ...REQUIRED_BLOCKCHANNELS.map((value) => ({ valueName: "BLOCKCHANNEL", value })),
  ];
  const xml = composeCap({ ...input, parameters });
  const alertIssues = validateTestAlert(xml, { strict });
  if (alertIssues.length) throw new TestAlertError("composed alert refused", alertIssues);
  return xml;
}
