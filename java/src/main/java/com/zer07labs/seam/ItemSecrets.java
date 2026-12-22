package com.zer07labs.seam;

import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.Reader;
import java.util.ArrayList;
import java.util.List;

/** The decoded secrets body of a v8 record: one key and one salt for each held item. */
public record ItemSecrets(List<Secret> secrets) {
  /** The 32-byte key and salt of the held item at {@code position} (counted from 0). */
  public record Secret(int position, byte[] key, byte[] salt) {}

  /**
   * Decode a secrets body. {@code items} are the items of the same record: the positions must be exactly
   * those of its held items, in order.
   *
   * @throws CommitmentRefusal {@code secrets_truncated}, {@code secrets_version}, {@code secrets_count},
   *     {@code secrets_trailing} or {@code secrets_positions}.
   */
  public static ItemSecrets decode(byte[] body, SealedItems items) {
    Reader r = new Reader(body, 0, "secrets_truncated");
    if (r.u8() != 1) throw new CommitmentRefusal("secrets_version");
    int count = r.u8();
    if (count < 1 || count > SealedItems.MAX_ITEMS) throw new CommitmentRefusal("secrets_count");
    List<Secret> secrets = new ArrayList<>(count);
    List<Integer> positions = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      Secret s = new Secret(r.u8(), r.take(32), r.take(32));
      secrets.add(s);
      positions.add(s.position());
    }
    r.done("secrets_trailing");
    if (!positions.equals(items.heldPositions())) throw new CommitmentRefusal("secrets_positions");
    return new ItemSecrets(List.copyOf(secrets));
  }
}
