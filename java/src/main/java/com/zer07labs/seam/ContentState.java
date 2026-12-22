package com.zer07labs.seam;

/**
 * What a reader could learn about the content of a sealed record. {@link #wire()} is the word an API or
 * a report carries. A reader gives the answer yes only when the record verifies and its content is {@link
 * #COMPLETE}.
 */
public enum ContentState {
  /** The content was erased. */
  ERASED("erased"),
  /** An item says "refuse what you do not know", and this reader does not know it. */
  UNKNOWN_ITEM("unknown_item"),
  /** The record has content that was not shown to this reader. */
  NOT_SHOWN("not_shown"),
  /** The content should be there and is not. */
  MISSING("missing"),
  /** The content cannot be fetched at the moment. */
  NOT_AVAILABLE_NOW("not_available_now"),
  /** Nothing is missing. */
  COMPLETE("complete");

  private final String wire;

  ContentState(String wire) {
    this.wire = wire;
  }

  /** The wire word. */
  public String wire() {
    return wire;
  }

  /** Whether this word says complete. A word from a later version, or none, never does. */
  public static boolean isComplete(String word) {
    return COMPLETE.wire.equals(word);
  }
}
