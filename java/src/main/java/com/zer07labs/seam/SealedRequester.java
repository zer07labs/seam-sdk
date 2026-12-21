package com.zer07labs.seam;

import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.Reader;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Who asked for the decision: a decoded requester body of a v8 record. {@code kind} is never 0; a kind
 * this version has no name for is kept as its number. {@code requesterHash} is {@link #hash} of the body,
 * in hex.
 */
public record SealedRequester(int kind, String id, String requesterHash) {
  /**
   * The {@code requester} member of a served v8 commitment: the sealed hash and, where the reader may see
   * them, the {@code raw} body ({@code null} when not shown).
   */
  public record Field(byte[] digest, byte[] raw) {}

  /**
   * Decode a requester body.
   *
   * @throws CommitmentRefusal {@code requester_version} or {@code requester_value}.
   */
  public static SealedRequester decode(byte[] body) {
    String bad = "requester_value";
    Reader r = new Reader(body, 0, bad);
    if (r.u8() != 1) throw new CommitmentRefusal("requester_version");
    r.take(32);
    int kind = r.u8();
    byte[] id = r.rest();
    if (kind == 0 || id.length == 0) throw new CommitmentRefusal(bad);
    return new SealedRequester(
        kind, SeamCrypto.strictUtf8(id, bad), HexFormat.of().formatHex(hash(body)));
  }

  /** The requester hash the commitment digest binds. No requester is the empty body. */
  public static byte[] hash(byte[] body) {
    ByteArrayOutputStream h = new ByteArrayOutputStream();
    SeamCrypto.be64Frame(h, "seam-requester:v1".getBytes(StandardCharsets.US_ASCII));
    h.writeBytes(body);
    return SeamCrypto.sha256(h.toByteArray());
  }

  /** The rules on a served field. Its hash must be there, 32 bytes, and not the hash of nothing. */
  static void check(Field f) {
    SeamCrypto.requireHash(f.digest(), "requester_hash_missing");
    if (Arrays.equals(f.digest(), hash(new byte[0]))) {
      throw new CommitmentRefusal("public_empty_field");
    }
    if (f.raw() == null) return;
    decode(f.raw());
    if (!Arrays.equals(hash(f.raw()), f.digest())) {
      throw new CommitmentRefusal("requester_hash_mismatch");
    }
  }
}
