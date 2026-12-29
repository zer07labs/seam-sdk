package com.zer07labs.seam;

import com.google.protobuf.CodedInputStream;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.StringJoiner;

/**
 * The contexts of a decision and the rights stamp among them. Vectors: {@code
 * conformance/v8/stamp-vectors.json}.
 *
 * <p>A document sent with a decision is sealed by name only. Whoever holds the document can compare: the
 * answer says whether the decision names exactly these bytes, never whether the stamp is good.
 */
public final class RightsStamp {
  private RightsStamp() {}

  /** The {@code doc_type} of a rights stamp. */
  public static final String DOC_TYPE = "loop.rights_stamp.v1";

  /** What a decision and a rights stamp have to do with each other. */
  public enum State {
    /** The decision names exactly these bytes. */
    SEALED_HERE("sealed_here"),
    /** It names its contexts, and this stamp is not one of them. */
    NOT_IN_RECORD("not_in_record"),
    /** It has contexts, and no stamp was given. */
    NOT_SHOWN("not_shown"),
    /** It has no context, so no stamp. */
    NONE("none"),
    /** This form does not list them; the seal event covers them. */
    LOOK_ELSEWHERE("look_elsewhere");

    private final String wire;

    State(String wire) {
      this.wire = wire;
    }

    /** The word a report carries. */
    public String wire() {
      return wire;
    }
  }

  /** The name (ctx_ref) a decision seals for a document whose bytes came with the request. */
  public static String contextName(byte[] document) {
    StringJoiner text = new StringJoiner(",", "{\"content\":[", "]}");
    for (byte b : document) text.add(Integer.toString(b & 0xff));
    byte[] hash = SeamCrypto.sha256(text.toString().getBytes(StandardCharsets.US_ASCII));
    return "sha256:" + HexFormat.of().formatHex(hash);
  }

  /**
   * Compares the names a decision seals ({@link CommitmentProof.CommitmentProofReport#contexts}) with a
   * rights stamp, given as the exact bytes that were sent. {@code null} contexts are "this form does not
   * list them", an empty list is "none"; a {@code null} stamp is "none to compare". No answer changes
   * whether the decision is verified, and none says that the stamp gives the right.
   *
   * @throws CommitmentRefusal {@code not_a_stamp} for bytes that are no rights stamp.
   */
  public static State compare(List<String> contexts, byte[] stamp) {
    if (stamp != null && !isStamp(stamp)) throw new CommitmentRefusal("not_a_stamp");
    if (contexts == null) return State.LOOK_ELSEWHERE;
    if (stamp != null) {
      return contexts.contains(contextName(stamp)) ? State.SEALED_HERE : State.NOT_IN_RECORD;
    }
    return contexts.isEmpty() ? State.NONE : State.NOT_SHOWN;
  }

  // SignedDocument: 1 signed_bytes, 2 doc_type, 3 digest, 4 signatures {1 key_id, 2 signature}. Any other
  // field is passed over.
  private static boolean isStamp(byte[] stamp) {
    try {
      CodedInputStream in = CodedInputStream.newInstance(stamp);
      String docType = "";
      for (int tag = in.readTag(); tag != 0; tag = in.readTag()) {
        switch (tag >>> 3) {
          case 1 -> bytes(in, tag);
          case 2 -> docType = text(in, tag);
          case 3 -> text(in, tag);
          case 4 -> {
            CodedInputStream signature = CodedInputStream.newInstance(bytes(in, tag));
            for (int t = signature.readTag(); t != 0; t = signature.readTag()) {
              switch (t >>> 3) {
                case 1 -> text(signature, t);
                case 2 -> bytes(signature, t);
                default -> skip(signature, t);
              }
            }
          }
          default -> skip(in, tag);
        }
      }
      return docType.equals(DOC_TYPE);
    } catch (IOException e) {
      return false;
    }
  }

  private static byte[] bytes(CodedInputStream in, int tag) throws IOException {
    if ((tag & 7) != 2) throw new IOException("not a length-delimited field");
    return in.readByteArray();
  }

  private static String text(CodedInputStream in, int tag) throws IOException {
    if ((tag & 7) != 2) throw new IOException("not a length-delimited field");
    return in.readStringRequireUtf8();
  }

  private static void skip(CodedInputStream in, int tag) throws IOException {
    if (!in.skipField(tag)) throw new IOException("a group ends that did not begin");
  }
}
