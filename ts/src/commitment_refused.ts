// The refusal every commitment reader throws. A leaf module: classes that extend it at load import it from
// here, so no module cycle can hand them an undefined base class.

/** A refusal under the v6 / Gate-block specs. It refuses the whole commitment, before anything is hashed.
 * `rule` names the spec rule this implementation hit first; it is ADVISORY (spec §Refusal rules): where an
 * input breaks several rules, another conforming port may name a different one. Only the refusal is
 * normative. */
export class CommitmentRefusedError extends Error {
  readonly rule: string;
  constructor(rule: string, detail?: string) {
    super(detail ? `${rule}: ${detail}` : rule);
    this.name = "CommitmentRefusedError";
    this.rule = rule;
  }
}

export function refuse(rule: string, detail?: string): never {
  throw new CommitmentRefusedError(rule, detail);
}
