// TLS by default (security-q1 P2): `connect` refuses plaintext http:// to a non-loopback host.

import { test } from "node:test";
import assert from "node:assert/strict";

import { SeamClient } from "../src/client.js";
import { SeamAdminClient } from "../src/admin.js";
import { InsecureTransportError as Exported } from "../src/index.js";
import {
  InsecureTransportError,
  assertTransportSecurity,
  isLoopbackHost,
} from "../src/transport_security.js";

const ALLOWED = [
  "http://127.0.0.1:8090",
  "http://127.1.2.3:1",
  "http://localhost:8090",
  "HTTP://LOCALHOST:1",
  "http://[::1]:8090",
  "https://seam.example.com",
  "https://10.0.0.1:443",
];

const REFUSED = [
  "http://seam.example.com:8090",
  "http://10.0.0.1:8090",
  "http://0.0.0.0:8090",
  "http://localhost.evil.com",
  "http://127.0.0.1.nip.io",
  "http://[::ffff:127.0.0.1]:1",
  "http://[2001:db8::1]:443",
  "ftp://localhost",
  "unix:///tmp/seam.sock",
  "not a url",
  "",
];

test("allowed base URLs pass", () => {
  for (const u of ALLOWED) assert.doesNotThrow(() => assertTransportSecurity(u), u);
});

test("plaintext to a non-loopback host, or a non-http(s) URL, is refused", () => {
  for (const u of REFUSED) assert.throws(() => assertTransportSecurity(u), InsecureTransportError, u);
});

test("allowInsecure permits http:// to a remote host, never another scheme", () => {
  assert.doesNotThrow(() => assertTransportSecurity("http://seam.example.com:8090", true));
  assert.throws(() => assertTransportSecurity("ftp://seam.example.com", true), InsecureTransportError);
});

test("isLoopbackHost does not resolve names and bounds octets", () => {
  assert.equal(isLoopbackHost("127.0.0.1"), true);
  assert.equal(isLoopbackHost("127.300.0.1"), false);
  assert.equal(isLoopbackHost("seam-runtime"), false);
});

test("SeamClient.connect refuses http:// remote and names both fixes", () => {
  assert.throws(
    () => SeamClient.connect("http://seam.example.com:8090"),
    (e: unknown) =>
      e instanceof InsecureTransportError && /https:\/\//.test(e.message) && /allowInsecure/.test(e.message),
  );
  assert.throws(() => SeamClient.connect("http://seam.example.com:8090", { tenant: "acme" }), InsecureTransportError);
});

test("SeamAdminClient.connect refuses http:// remote, with and without a token", () => {
  assert.throws(() => SeamAdminClient.connect("http://seam.example.com:8091"), InsecureTransportError);
  assert.throws(
    () => SeamAdminClient.connect("http://seam.example.com:8091", { token: "opaque-operator-token" }),
    InsecureTransportError,
  );
});

test("loopback http://, https:// and the explicit opt-in connect", () => {
  for (const u of ["http://127.0.0.1:1", "http://[::1]:1", "https://seam.example.com"]) {
    SeamClient.connect(u).close();
    SeamAdminClient.connect(u).close();
  }
  SeamClient.connect("http://seam.example.com:8090", { allowInsecure: true }).close();
  SeamAdminClient.connect("http://seam.example.com:8091", { allowInsecure: true }).close();
});

test("InsecureTransportError is exported from the package index", () => {
  assert.equal(Exported, InsecureTransportError);
});
