// The runtime-minted person-decision records, and one of them as each reader takes it. Shared by the
// proof reader's tests and verifyTct's.

import { readFileSync } from "node:fs";

import type { Commitment, ExplanationEntryInput } from "../src/index.js";

export type Row = Record<string, any>;

const RECORDS: Row = JSON.parse(
  readFileSync(new URL("../../conformance/v7/person_decision_records.json", import.meta.url), "utf8"),
);
export const CASES: Row[] = RECORDS.cases;
export const ISSUER: string = RECORDS.issuer_aid;
export const DECISION: string = RECORDS.decision_id;
export const OTHER: string = RECORDS.other_decision_id;
export const NAMESPACE: string = RECORDS.namespace;
export const SEAL_MS: number = RECORDS.seal_ms;
export const NOW_S = Math.floor(SEAL_MS / 1000);

/** A fresh copy of one record's proof, free to edit. */
export const proofOf = (name: string): Row =>
  structuredClone(CASES.find((c) => c.name === name)!.proof);

/** The signed token of a proof, as text. */
export const tokenOf = (proof: Row): string =>
  Buffer.from(proof.signed_artifact).toString("utf8");

/** The proof as the commitment `verifyTct` takes. */
export const commitmentOf = (proof: Row): Commitment =>
  ({
    ...proof,
    explanation: proof.explanation.map(
      (e: Row): ExplanationEntryInput =>
        ({
          ...e,
          voter_verification: e.voter_verification && {
            ...e.voter_verification,
            signer_certificate: e.voter_verification.signer_certificate ?? [],
          },
        }) as ExplanationEntryInput,
    ),
  }) as Commitment;
