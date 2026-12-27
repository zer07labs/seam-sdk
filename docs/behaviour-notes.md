# Behaviour notes

Short notes on behaviour that is easy to misread, and why it is that way.

## A wrong TLS setting looks like an outage (Python)

`connect(...)` opens verified TLS unless the target is loopback or you pass `allow_insecure=True`. If the
server at a remote target speaks plaintext, the first call fails in the TLS handshake and raises
`UnavailableError`, the same class as a server that is down. Code that treats "unavailable" as an outage and
goes on without a decision would do the same here. Check the setting once at start-up, for example with
`server_info()`. For a plaintext target on purpose, pass `allow_insecure=True`.

## `toJSON()` is not called when a tool input is canonicalized (TypeScript)

`jcsCanonicalize` refuses an object that has a `toJSON` method with a `TypeError`, where `JSON.stringify`
would call it. The signed digest would otherwise depend on a method that nobody can see in the digest.
Convert such objects to plain data first. Properties whose key is a symbol are left out, as `JSON.stringify`
leaves them out.

## Canonical bytes you pass yourself are your responsibility

With `authorize(canonical=...)` the runtime checks the form of the digest, the size, that the bytes are UTF-8,
and that they hash to the digest. It does not check that they are canonical JSON. Someone who later
canonicalizes the same input again gets a different digest if yours were not. If you don't need your own
bytes, pass `tool_input` and the SDK does it. With `digest_only=True` the bytes are not sent, so only the form
of the digest is checked.

## The verifier links no Seam code

`verify/` depends on no Seam crate, and CI refuses one. Its results are checked against vectors that the
runtime's own code produced. New digest and chain checks are written from the published specs: agreement
between two implementations says little when one copied the other. Where a spec leaves something open, have
the spec changed.

## `seam-verify bundle`: a member that does not parse is exit 2

If `events.jsonl` or `anchor.json` in a bundle does not parse, the bundle fails with exit 2. Exit 1 is kept
for a directory or a `manifest.json` that cannot be read, when there was nothing to check.

## Release tags are not moved

A published version is never tagged again; a mistake takes the next version. A root tag was moved only when
nothing had been published under it. A tag also has to sit on a commit that had its own CI run, because
publishing reads the result of that commit and refuses when there is none.
