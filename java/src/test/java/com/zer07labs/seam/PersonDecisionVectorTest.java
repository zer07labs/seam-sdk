package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * person-decision.v1: every row of {@code conformance/person_decision_v1_vector.json} (seam-runtime's
 * frozen vector). Each case rebuilds {@code content} and {@code signed} byte for byte, then reads the
 * offline verdict in the spec's order: the signature first ({@code bad_signature}), then the offline
 * window ({@code lifetime}). Twin of Python {@code tests/test_person_decision_vector.py} (the sign
 * helper excepted: this SDK carries none).
 *
 * <p>The vector is read with {@link JsonParser}, not a {@code Map<String, Object>}: {@code
 * u64_max_times} carries {@code 2^64 - 1}, which a double cannot hold.
 */
class PersonDecisionVectorTest {
  private static final HexFormat HEX = HexFormat.of();

  static JsonObject vector() throws Exception {
    return JsonParser.parseString(
            Files.readString(Path.of("..", "conformance", "person_decision_v1_vector.json")))
        .getAsJsonObject();
  }

  private static Map<String, JsonObject> cases() throws Exception {
    Map<String, JsonObject> out = new HashMap<>();
    for (JsonElement c : vector().getAsJsonArray("cases")) {
      out.put(c.getAsJsonObject().get("name").getAsString(), c.getAsJsonObject());
    }
    return out;
  }

  /** An unsigned 64-bit JSON integer, exactly. */
  static long u64(JsonElement e) {
    BigInteger v = e.getAsBigInteger();
    if (v.signum() < 0 || v.bitLength() > 64) throw new AssertionError("not a u64: " + v);
    return v.longValue();
  }

  private static String s(JsonObject f, String k) {
    return f.get(k).getAsString();
  }

  private static byte[] content(JsonObject f) {
    return PersonDecision.content(
        s(f, "tenant"),
        s(f, "namespace"),
        s(f, "decision_id"),
        s(f, "case_digest"),
        s(f, "action"));
  }

  private static byte[] signed(JsonObject f, byte[] content) {
    return PersonDecision.signed(
        s(f, "issuer"),
        s(f, "audience"),
        s(f, "voter_aid"),
        s(f, "participant"),
        content,
        u64(f.get("issued_at_ms")),
        u64(f.get("expires_at_ms")),
        s(f, "reason"));
  }

  private static String offline(JsonObject c) {
    JsonObject f = c.getAsJsonObject("fields");
    byte[] m = signed(f, content(f));
    if (!PersonDecision.signatureOk(s(f, "voter_aid"), m, HEX.parseHex(s(c, "signature_hex")))) {
      return "bad_signature";
    }
    if (!PersonDecision.offlineWindowHolds(
        u64(f.get("issued_at_ms")), u64(f.get("expires_at_ms")), u64(f.get("accepted_at_ms")))) {
      return "lifetime";
    }
    return "ok";
  }

  @Test
  void theVectorIsTheOneThisReaderKnows() throws Exception {
    JsonObject v = vector();
    assertEquals(PersonDecision.DOMAIN, v.get("domain").getAsString());
    assertEquals(PersonDecision.MAX_SKEW_MS, v.get("skew_ms").getAsLong());
    assertEquals(
        PersonDecision.MAX_LIFETIME_MS_DEFAULT,
        v.get("admission_max_lifetime_ms_default").getAsLong());
    JsonArray rows = v.getAsJsonArray("cases");
    assertEquals(32, rows.size());
    assertEquals(32, cases().size());
  }

  @Test
  void everyCaseBuildsItsBytesAndReadsItsVerdict() throws Exception {
    int n = 0;
    for (JsonElement e : vector().getAsJsonArray("cases")) {
      JsonObject c = e.getAsJsonObject();
      String name = s(c, "name");
      JsonObject f = c.getAsJsonObject("fields");
      byte[] content = content(f);
      assertEquals(s(c, "content_hex"), HEX.formatHex(content), name);
      assertEquals(s(c, "signed_hex"), HEX.formatHex(signed(f, content)), name);
      assertEquals(
          c.getAsJsonObject("expect").get("offline").getAsString(), offline(c), name);
      n++;
    }
    assertEquals(32, n);
  }

  @Test
  void theCaseDigestReadsAsTextOrRawBytes() throws Exception {
    JsonObject c = cases().get("ed25519");
    JsonObject f = c.getAsJsonObject("fields");
    byte[] raw = HEX.parseHex(s(f, "case_digest").substring("sha256:".length()));
    assertArrayEquals(
        HEX.parseHex(s(c, "content_hex")),
        PersonDecision.content(
            s(f, "tenant"), s(f, "namespace"), s(f, "decision_id"), raw, s(f, "action")));
    String[] bads = {"sha256:" + "A".repeat(64), "sha256:" + "a".repeat(63), "a".repeat(64)};
    for (String bad : bads) {
      assertThrows(
          IllegalArgumentException.class, () -> PersonDecision.content("t", "n", "d", bad, "a"));
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> PersonDecision.content("t", "n", "d", new byte[31], "a"));
  }

  @Test
  void theOfflineWindowHasNoMaximum() {
    long max = -1L; // 2^64 - 1
    assertTrue(PersonDecision.offlineWindowHolds(0, max, 5));
    assertFalse(PersonDecision.offlineWindowHolds(10, 9, 9));
    assertTrue(PersonDecision.offlineWindowHolds(60_000, 70_000, 0));
    assertFalse(PersonDecision.offlineWindowHolds(60_001, 70_000, 0));
    assertFalse(PersonDecision.offlineWindowHolds(0, 10, 11));
    assertTrue(PersonDecision.offlineWindowHolds(max, max, max));
    // accepted + 60 s saturates at u64::MAX instead of wrapping to a small value.
    assertTrue(PersonDecision.offlineWindowHolds(max, max, max - 1));
    assertFalse(PersonDecision.offlineWindowHolds(max, max, max - 60_001));
  }

  @Test
  void anAidOfAnotherFormNeverVerifies() throws Exception {
    JsonObject c = cases().get("ed25519");
    JsonObject f = c.getAsJsonObject("fields");
    byte[] m = signed(f, content(f));
    byte[] sig = HEX.parseHex(s(c, "signature_hex"));
    String aid = s(f, "voter_aid");
    assertTrue(PersonDecision.signatureOk(aid, m, sig));
    String bare = "aid:pubkey:" + aid.substring("aid:pubkey:ed25519:".length());
    assertTrue(PersonDecision.signatureOk(bare, m, sig));
    for (String other :
        new String[] {"aid:pubkey:p256:" + aid.substring(19), "aid:key:x", aid + "=", "", null}) {
      assertFalse(PersonDecision.signatureOk(other, m, sig), String.valueOf(other));
    }
  }

  @Test
  void aP256KeyThatIsNotACompressedPointNeverVerifies() throws Exception {
    JsonObject c = cases().get("p256");
    JsonObject f = c.getAsJsonObject("fields");
    byte[] m = signed(f, content(f));
    byte[] sig = HEX.parseHex(s(c, "signature_hex"));
    String aid = s(f, "voter_aid");
    assertTrue(PersonDecision.signatureOk(aid, m, sig));
    byte[] key =
        SeamCrypto.b64urlDecodeStrict(aid.substring("aid:pubkey:p256:".length()));
    // The other y parity is the negated point: a valid key, but not the signer's.
    byte[] flipped = key.clone();
    flipped[0] = (byte) (flipped[0] == 2 ? 3 : 2);
    byte[] uncompressedTag = key.clone();
    uncompressedTag[0] = 4;
    byte[] offCurve = key.clone();
    offCurve[0] = 2;
    for (int i = 1; i < 33; i++) offCurve[i] = (byte) 0xFF; // x >= p
    for (byte[] k : new byte[][] {flipped, uncompressedTag, offCurve, new byte[33]}) {
      String other =
          "aid:pubkey:p256:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(k);
      assertFalse(PersonDecision.signatureOk(other, m, sig), other);
    }
  }
}
