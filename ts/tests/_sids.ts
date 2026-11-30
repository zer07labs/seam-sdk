// Stage B (D2): the SDK refuses a non-UUIDv7 session id before any RPC, so a test that opens a session
// or runs a decision needs a real v7. `sid(label)` mints one per label, stable within a test run, so a
// test can name "the same session" twice. Mirrors `python/tests/_sids.py`.

import { newSessionId } from "../src/ids.js";

const minted = new Map<string, string>();

export function sid(label: string): string {
  let id = minted.get(label);
  if (id === undefined) {
    id = newSessionId();
    minted.set(label, id);
  }
  return id;
}
