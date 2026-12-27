# Behaviour notes

Short notes on behaviour that is easy to misread, and why it is that way.

## A wrong TLS setting looks like an outage (Python)

`connect(...)` opens verified TLS unless the target is loopback or you pass `allow_insecure=True`. If the
server at a remote target speaks plaintext, the first call fails in the TLS handshake and raises
`UnavailableError`, the same class as a server that is down. Code that treats "unavailable" as an outage and
goes on without a decision would do the same here. Check the setting once at start-up, for example with
`SeamClient.server_info()`. For a plaintext target on purpose, pass `allow_insecure=True`.

## `toJSON()` is not called when a tool input is canonicalized (TypeScript)

`jcsCanonicalize` never calls `toJSON()`, where `JSON.stringify` would. The signed digest would otherwise
depend on a method that nobody can see in the digest. A class instance, or an object with `toJSON` as an
ordinary property, is refused with a `TypeError`. A non-enumerable `toJSON` is ignored like any other
non-enumerable property. Convert such objects to plain data first. Properties whose key is a symbol are left
out, as `JSON.stringify` leaves them out.

## Canonical bytes you pass yourself are your responsibility

With `authorize(canonical=...)` (TypeScript: the `canonical` option) the runtime checks the form of the
digest, the size, that the bytes are UTF-8, and that they hash to the digest. It does not check that they
are canonical JSON. Someone who later canonicalizes the same input again gets a different digest if yours
were not. If you don't need your own bytes, pass `tool_input` (`toolInput`) and the SDK does it. With
`digest_only=True` (`digestOnly`) the bytes are not sent, so only the form of the digest is checked.

## `seam-verify` links no Seam code

The verifier depends on no Seam crate, and CI refuses one. Its results are checked against vectors that the
runtime's own code produced.

## `seam-verify bundle`: a member that does not parse is exit 2

If `manifest.json`, `events.jsonl` or `anchor.json` in a bundle does not parse, the bundle fails with exit
2. Exit 1 means nothing was checked: the directory or `manifest.json` cannot be read, or the command line or
the `--issuer` value is wrong.
