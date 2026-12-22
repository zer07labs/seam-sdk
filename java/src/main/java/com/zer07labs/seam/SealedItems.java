package com.zer07labs.seam;

import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.Reader;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The decoded items body of a v8 record: what the decision was about and what it refers to. {@code
 * criticalTypes} are the types from {@code 0x8000} up, each once and rising: a reader that does not know
 * one of them must refuse the record. {@code unknownItem} says that this body has such a type this reader
 * does not know. {@code itemsHash} is {@link #hash} of the body, in hex.
 */
public record SealedItems(
    List<Item> items, boolean unknownItem, String itemsHash, List<Integer> criticalTypes) {
  /** The item type of content that is held outside the record. */
  public static final int HELD = 0x8001;

  static final int MAX_ITEMS = 16;
  private static final int MAX_BODY = 4096;
  private static final int FIRST_CRITICAL = 0x8000;

  /** One item. {@link #kind()} is its word. */
  public sealed interface Item permits Held, Reference, Decision, Other {
    int type();

    String kind();
  }

  /**
   * Content held outside the record. {@code messageNumber}, {@code plainLength} and {@code storedLength}
   * are unsigned 32-bit values. {@code proof} is {@link #partProof} of the plain content; {@code
   * storedHash} is the SHA-256 of the stored bytes.
   */
  public record Held(
      int role,
      int media,
      long messageNumber,
      long plainLength,
      long storedLength,
      byte[] proof,
      byte[] storedHash)
      implements Item {
    @Override
    public int type() {
      return HELD;
    }

    @Override
    public String kind() {
      return "held";
    }

    /** Whether {@code plain} is the content this item was sealed with. {@code salt} is its secret's. */
    public boolean proves(byte[] salt, byte[] plain) {
      return salt.length == 32
          && plain.length == plainLength
          && plain.length >= 1
          && plain.length <= MAX_PLAIN
          && role >= 0 && role <= 0xFF && media >= 0 && media <= 0xFFFF
          && MessageDigest.isEqual(partProof(salt, role, media, plain), proof);
    }
  }

  /** An object in another system. {@code hash} is {@code null} when none was given. */
  public record Reference(String system, String id, byte[] hash) implements Item {
    @Override
    public int type() {
      return 0x0001;
    }

    @Override
    public String kind() {
      return "reference";
    }
  }

  /** Another decision. {@code hash} is {@code null} when none was given. */
  public record Decision(int relation, String id, byte[] hash) implements Item {
    @Override
    public int type() {
      return 0x0002;
    }

    @Override
    public String kind() {
      return "decision";
    }
  }

  /**
   * An item of a type this version does not read. Its kind is {@code must_refuse} for a critical type,
   * {@code customer_box} for {@code 0x4000..0x4fff}, else {@code unknown}.
   */
  public record Other(int type, byte[] value) implements Item {
    @Override
    public String kind() {
      if (type >= FIRST_CRITICAL) return "must_refuse";
      return type >> 12 == 4 ? "customer_box" : "unknown";
    }
  }

  /**
   * The {@code items} member of a served v8 commitment: the sealed hash, the critical types (unsigned
   * 32-bit values) and, where the reader may see them, the {@code raw} body ({@code null} when not shown).
   */
  public record Field(byte[] digest, List<Integer> criticalTypes, byte[] raw) {}

  /**
   * Decode an items body. An unknown critical type is not refused here: it is {@link #unknownItem()}.
   *
   * @throws CommitmentRefusal {@code items_too_long}, {@code items_truncated}, {@code items_version},
   *     {@code items_count}, {@code item_value}, {@code items_order} or {@code items_trailing}.
   */
  public static SealedItems decode(byte[] body) {
    if (body.length > MAX_BODY) throw refused("items_too_long");
    Reader r = new Reader(body, 0, "items_truncated");
    if (r.u8() != 1) throw refused("items_version");
    r.take(32);
    int count = r.u8();
    if (count < 1 || count > MAX_ITEMS) throw refused("items_count");
    List<Item> items = new ArrayList<>(count);
    List<Integer> critical = new ArrayList<>();
    byte[] before = null;
    for (int i = 0; i < count; i++) {
      int type = r.be16();
      byte[] value = r.take(r.be16());
      items.add(item(type, value));
      byte[] key =
          ByteBuffer.allocate(2 + value.length).putShort((short) type).put(value).array();
      if (before != null && Arrays.compareUnsigned(before, key) >= 0) throw refused("items_order");
      before = key;
      if (type >= FIRST_CRITICAL && !critical.contains(type)) critical.add(type);
    }
    r.done("items_trailing");
    return new SealedItems(
        List.copyOf(items),
        hasUnknown(critical),
        HexFormat.of().formatHex(hash(body)),
        List.copyOf(critical));
  }

  private static Item item(int type, byte[] value) {
    String bad = "item_value";
    Reader r = new Reader(value, 0, bad);
    Item item;
    switch (type) {
      case HELD -> {
        Held h =
            new Held(r.u8(), r.be16(), r.be32(), r.be32(), r.be32(), r.take(32), r.take(32));
        // 42 is what the stored form adds to one byte of content.
        if (h.role() == 0 || h.media() == 0 || h.plainLength() == 0 || h.storedLength() < 42) {
          throw refused(bad);
        }
        item = h;
      }
      case 0x0001 -> item = new Reference(name(r), name(r), optionalHash(r));
      case 0x0002 -> {
        int relation = r.u8();
        if (relation == 0) throw refused(bad);
        item = new Decision(relation, name(r), optionalHash(r));
      }
      default -> {
        return new Other(type, value);
      }
    }
    r.done(bad);
    return item;
  }

  private static String name(Reader r) {
    byte[] raw = r.take(r.u8());
    if (raw.length == 0) throw refused("item_value");
    return SeamCrypto.strictUtf8(raw, "item_value");
  }

  private static byte[] optionalHash(Reader r) {
    int kind = r.u8();
    if (kind > 1) throw refused("item_value");
    return kind == 0 ? null : r.take(32);
  }

  /** The items hash the commitment digest binds. No items is the empty body. */
  public static byte[] hash(byte[] body) {
    ByteArrayOutputStream h = new ByteArrayOutputStream();
    SeamCrypto.be64Frame(h, "seam-items:v1".getBytes(StandardCharsets.US_ASCII));
    h.writeBytes(body);
    return SeamCrypto.sha256(h.toByteArray());
  }

  /** The most bytes one held content has: 16 MiB. */
  public static final int MAX_PLAIN = 16_777_216;

  /**
   * The proof of one held content: HMAC-SHA256 under its 32-byte {@code salt} over the role, the media
   * type and the plain content, which is 1 to {@link #MAX_PLAIN} bytes.
   */
  public static byte[] partProof(byte[] salt, int role, int media, byte[] plain) {
    if (salt.length != 32) {
      throw new IllegalArgumentException("the salt is 32 bytes");
    }
    if (role < 0 || role > 0xFF || media < 0 || media > 0xFFFF) {
      throw new IllegalArgumentException("the role is one byte and the media type two");
    }
    if (plain.length < 1 || plain.length > MAX_PLAIN) {
      throw new IllegalArgumentException("the content is 1 to 16,777,216 bytes");
    }
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(salt, "HmacSHA256"));
      mac.update("seam.part.v1".getBytes(StandardCharsets.US_ASCII));
      mac.update(
          ByteBuffer.allocate(7).put((byte) role).putShort((short) media).putInt(plain.length)
              .array());
      return mac.doFinal(plain);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The positions of the held items, counted from 0. */
  List<Integer> heldPositions() {
    List<Integer> out = new ArrayList<>();
    for (int i = 0; i < items.size(); i++) if (items.get(i) instanceof Held) out.add(i);
    return out;
  }

  /** Whether a critical type is one this reader does not know. */
  static boolean hasUnknown(List<Integer> criticalTypes) {
    return criticalTypes.stream().anyMatch(t -> t != HELD);
  }

  /**
   * The rules on a served field, before the digest. What the digest binds does not say whether the shown
   * body is the one it was made from, so that is compared here.
   */
  static void check(Field f) {
    SeamCrypto.requireHash(f.digest(), "items_hash_missing");
    if (Arrays.equals(f.digest(), hash(new byte[0]))) throw refused("public_empty_field");
    checkCriticalTypes(f.criticalTypes());
    if (f.raw() == null) return;
    SealedItems read = decode(f.raw());
    if (!Arrays.equals(hash(f.raw()), f.digest())) throw refused("items_hash_mismatch");
    if (!read.criticalTypes().equals(f.criticalTypes())) throw refused("critical_types_mismatch");
  }

  /** Each type is in {@code 0x8000..0xffff}, and they rise. */
  static void checkCriticalTypes(List<Integer> types) {
    if (types == null) throw refused("critical_types_form");
    int before = FIRST_CRITICAL - 1;
    for (int t : types) {
      if (t <= before || t > 0xffff) throw refused("critical_types_form");
      before = t;
    }
  }

  private static CommitmentRefusal refused(String rule) {
    return new CommitmentRefusal(rule);
  }
}
