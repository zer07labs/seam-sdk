// Transport security for `SeamClient.connect` / `SeamAdminClient.connect` (security-q1 P2).
//
// The base URL's scheme decides TLS in connect-node, so there is no default to flip here: the TS form
// of "TLS by default" is that `http://` (plaintext) is accepted only where it does not cross a network
// — a loopback host — or where the caller opted in with `allowInsecure: true`. Anything else throws
// before a session or socket exists, so the admin client can never put its operator token on the wire
// in the clear by accident. The URL is never rewritten to `https://`: that would change an explicit
// caller input instead of reporting it.
//
// Loopback is decided on the URL as WHATWG `URL` parses it — the same parser connect-node hands the
// URL to, so the check sees the host the transport will dial. Hostnames are never resolved: only the
// literal `localhost`, an IPv4 literal in 127.0.0.0/8 and `[::1]` count. Mirrors the Python SDK's
// `seam_sdk._transport` rule.

/** Thrown by `connect` when the base URL would send plaintext to a non-loopback host, or is not an
 * `http(s)://` URL at all. */
export class InsecureTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InsecureTransportError";
  }
}

const IPV4_LOOPBACK = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** True iff `hostname` (as `URL.hostname` reports it) is a loopback host, without resolving it. */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host === "[::1]") return true;
  const m = IPV4_LOOPBACK.exec(host);
  return m !== null && m.slice(1).every((o) => Number(o) <= 255);
}

/**
 * Refuse a base URL that would carry traffic in plaintext across a network. `https:` always passes;
 * `http:` passes only for a loopback host or with `allowInsecure`; any other scheme, or a string that
 * is not a URL, throws {@link InsecureTransportError}.
 */
export function assertTransportSecurity(baseUrl: string, allowInsecure = false): void {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new InsecureTransportError(`connect() needs an http(s):// base URL, got ${JSON.stringify(baseUrl)}`);
  }
  if (url.protocol === "https:") return;
  if (url.protocol !== "http:") {
    throw new InsecureTransportError(
      `connect() needs an http(s):// base URL, got scheme ${JSON.stringify(url.protocol)} in ${JSON.stringify(baseUrl)}`,
    );
  }
  if (allowInsecure || isLoopbackHost(url.hostname)) return;
  throw new InsecureTransportError(
    `refusing a plaintext http:// connection to non-loopback host ${JSON.stringify(url.hostname)}: ` +
      "every call (and any operator token) would cross the network in the clear. Use an https:// URL, " +
      "or pass { allowInsecure: true } if plaintext on a network you control is really intended.",
  );
}
