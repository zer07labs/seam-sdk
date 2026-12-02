package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** seam-sdk#201 — mirrors python/tests/test_identity_file.py. */
class IdentityFileTest {
  private static final String AGENT_ID = "ap-clerk";
  private static final String TENANT = "acme";
  private static final String ENDPOINT = "seam.example:443";

  private static boolean posix() {
    return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  }

  private static IdentityFile.Created create(Path p) {
    return IdentityFile.create(p, AGENT_ID, TENANT, ENDPOINT);
  }

  @Test
  void generateIs32FreshCsprngBytes() {
    Agent a = Agent.generate();
    Agent b = Agent.generate();
    assertEquals(32, a.seed().length);
    assertFalse(java.util.Arrays.equals(a.seed(), b.seed()));
    assertNotEquals(a.aid(), b.aid());
  }

  @Test
  void roundTripAidEquality(@TempDir Path dir) {
    IdentityFile.Created c = create(dir.resolve("id.json"));
    IdentityFile.LoadedIdentity loaded = IdentityFile.load(c.path());
    assertEquals(c.aid(), loaded.aid());
    assertEquals(c.aid(), loaded.agent().aid());
    assertEquals(AGENT_ID, loaded.agentId());
    assertEquals(TENANT, loaded.tenant());
    assertEquals(ENDPOINT, loaded.endpoint());
  }

  @Test
  void createNeverReturnsTheSeed(@TempDir Path dir) throws Exception {
    IdentityFile.Created c = create(dir.resolve("id.json"));
    String seedHex = seedHexOf(c.path());
    assertFalse(c.toString().contains(seedHex));
    // The record's components are exactly (path, aid): there is no seed to reach.
    assertEquals(2, IdentityFile.Created.class.getRecordComponents().length);
  }

  @Test
  void toStringNeverPrintsTheSeed(@TempDir Path dir) throws Exception {
    IdentityFile.Created c = create(dir.resolve("id.json"));
    IdentityFile.LoadedIdentity loaded = IdentityFile.load(c.path());
    String seedHex = seedHexOf(c.path());
    assertFalse(loaded.toString().toLowerCase().contains(seedHex));
    assertFalse(loaded.agent().toString().toLowerCase().contains(seedHex));
    assertTrue(loaded.toString().contains(c.aid()));
  }

  @Test
  void fileIsSchemaV1WithTheAdaptersFieldNames(@TempDir Path dir) throws Exception {
    Path p = create(dir.resolve("id.json")).path();
    JsonObject data = JsonParser.parseString(Files.readString(p)).getAsJsonObject();
    assertEquals(
        List.of("version", "seed_hex", "agent_id", "tenant", "endpoint", "aid"),
        new ArrayList<>(data.keySet()));
    assertEquals(1, data.get("version").getAsInt());
    assertEquals(64, data.get("seed_hex").getAsString().length());
  }

  @Test
  void modeIs0600UnderUmask0(@TempDir Path dir) throws Exception {
    assumeTrue(posix(), "POSIX file modes");
    // The JVM cannot change its own umask, so the create runs in a child JVM started under umask 0.
    Path p = dir.resolve("id.json");
    String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    Process proc =
        new ProcessBuilder(
                "/bin/sh",
                "-c",
                "umask 000 && exec \"$0\" -cp \"$1\" com.zer07labs.seam.IdentityFileTest\\$UmaskProbe \"$2\"",
                java,
                System.getProperty("java.class.path"),
                p.toString())
            .inheritIO()
            .start();
    assertEquals(0, proc.waitFor(), "child create failed");
    assertEquals(
        "rw-------",
        PosixFilePermissions.toString(Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS)));
  }

  /** Child-JVM entry point for {@link #modeIs0600UnderUmask0}. */
  static final class UmaskProbe {
    public static void main(String[] args) {
      IdentityFile.create(Path.of(args[0]), AGENT_ID, TENANT, ENDPOINT);
    }
  }

  @Test
  void secondCreateRefusesAndLeavesBytesUnchanged(@TempDir Path dir) throws Exception {
    Path p = create(dir.resolve("id.json")).path();
    byte[] before = Files.readAllBytes(p);
    IdentityFileError e = assertThrows(IdentityFileError.class, () -> create(p));
    assertTrue(e.getMessage().contains("refusing to overwrite"), e.getMessage());
    assertArrayEquals(before, Files.readAllBytes(p));
  }

  @Test
  void symlinkAtTheTargetIsRefused(@TempDir Path root) throws Exception {
    assumeTrue(posix(), "symlinks");
    for (boolean dangling : new boolean[] {false, true}) {
      Path dir = Files.createDirectory(root.resolve("d" + dangling));
      Path target = dir.resolve("elsewhere.json");
      if (!dangling) Files.writeString(target, "untouched");
      Path link = Files.createSymbolicLink(dir.resolve("id.json"), target);
      IdentityFileError e = assertThrows(IdentityFileError.class, () -> create(link));
      assertTrue(e.getMessage().contains("refusing to overwrite"), e.getMessage());
      assertTrue(Files.isSymbolicLink(link));
      if (dangling) {
        assertFalse(Files.exists(target));
      } else {
        assertEquals("untouched", Files.readString(target));
      }
    }
  }

  @Test
  void noTempFileIsLeftBehind(@TempDir Path dir) throws Exception {
    Path p = create(dir.resolve("id.json")).path();
    assertThrows(IdentityFileError.class, () -> create(p));
    try (Stream<Path> s = Files.list(dir)) {
      assertEquals(List.of("id.json"), s.map(x -> x.getFileName().toString()).toList());
    }
  }

  @Test
  void emptyFieldIsRefusedBeforeAnythingIsWritten(@TempDir Path dir) throws Exception {
    String[][] cases = {
      {"agent_id", "", TENANT, ENDPOINT},
      {"tenant", AGENT_ID, "", ENDPOINT},
      {"endpoint", AGENT_ID, TENANT, ""},
    };
    for (String[] c : cases) {
      IdentityFileError e =
          assertThrows(
              IdentityFileError.class,
              () -> IdentityFile.create(dir.resolve("id.json"), c[1], c[2], c[3]));
      assertTrue(e.getMessage().contains(c[0]), e.getMessage());
      try (Stream<Path> s = Files.list(dir)) {
        assertEquals(0, s.count());
      }
    }
  }

  @Test
  void anExistingAdaptersFileStillLoads(@TempDir Path dir) throws Exception {
    byte[] seed = new byte[32];
    for (int i = 0; i < 32; i++) seed[i] = (byte) i;
    Path p = dir.resolve("partner.json");
    write0600(
        p,
        "{\"version\": 1, \"seed_hex\": \""
            + HexFormat.of().formatHex(seed)
            + "\", \"agent_id\": \"qa-confirm\", \"tenant\": \"t1\", \"endpoint\": \"localhost:50051\","
            + " \"comment\": \"extra keys are ignored\"}");
    IdentityFile.LoadedIdentity loaded = IdentityFile.load(p);
    assertArrayEquals(seed, loaded.agent().seed());
    assertEquals(new Agent(seed).aid(), loaded.aid());
  }

  @Test
  void nullPathFallsBackToTheEnvPointer(@TempDir Path dir) {
    // The JVM cannot set its own environment; load(null) reads $SEAM_BOOTSTRAP_FILE, and this pins
    // the refusal when it is unset plus the resolved-path half of the same code path.
    assumeTrue(System.getenv(IdentityFile.ENV_POINTER) == null, "SEAM_BOOTSTRAP_FILE is set");
    IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load());
    assertTrue(e.getMessage().contains(IdentityFile.ENV_POINTER), e.getMessage());
    IdentityFile.Created c = create(dir.resolve("id.json"));
    assertEquals(c.aid(), IdentityFile.loadResolved(c.path()).aid());
  }

  @Test
  void malformedFilesAreLoud(@TempDir Path dir) throws Exception {
    String[][] cases = {
      {"{\"version\": 2}", "version"},
      {"{\"version\": 1, \"seed_hex\": \"ab\"}", "64 hex"},
      {"{\"version\": 1, \"seed_hex\": \"" + "zz".repeat(32) + "\"}", "not valid hex"},
      {
        "{\"version\": 1, \"seed_hex\": \"" + "ab".repeat(32) + "\", \"agent_id\": \"a\", \"tenant\": \"t\"}",
        "endpoint"
      },
      {"[1, 2]", "JSON object"},
      {"{not json", "not valid JSON"},
    };
    int i = 0;
    for (String[] c : cases) {
      Path p = dir.resolve("bad" + i++ + ".json");
      write0600(p, c[0]);
      IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
      assertTrue(e.getMessage().contains(c[1]), c[0] + " -> " + e.getMessage());
    }
  }

  @Test
  void missingFileIsLoud(@TempDir Path dir) {
    IdentityFileError e =
        assertThrows(IdentityFileError.class, () -> IdentityFile.load(dir.resolve("nope.json")));
    assertTrue(e.getMessage().contains("not found"), e.getMessage());
  }

  // seam-sdk#274 (D-AID-RECORD): a created file records its AID; a recorded aid is verified on load.

  private static final String FIXTURE_SEED_HEX =
      "ddc1524b29efe5bc1b9e9ea141b2a4740ba3e4d52f781afa3c1ffb3a3970580c";
  private static final String FIXTURE_AID =
      "aid:pubkey:ed25519:9x_uM2PCzXE8pt6di2RwwKCkod7W5kctdLdoIVtKep4";

  @Test
  void createdFileRecordsTheReturnedAid(@TempDir Path dir) throws Exception {
    IdentityFile.Created c = create(dir.resolve("id.json"));
    JsonObject data = JsonParser.parseString(Files.readString(c.path())).getAsJsonObject();
    assertEquals(c.aid(), data.get("aid").getAsString());
    assertEquals(c.aid(), new Agent(HexFormat.of().parseHex(seedHexOf(c.path()))).aid());
  }

  private static Path writeWithAid(Path dir, String name, String aidJson) throws Exception {
    Path p = dir.resolve(name + ".json");
    write0600(
        p,
        "{\"version\": 1, \"seed_hex\": \""
            + FIXTURE_SEED_HEX
            + "\", \"agent_id\": \"a\", \"tenant\": \"t\", \"endpoint\": \"e:1\", \"aid\": "
            + aidJson
            + "}");
    return p;
  }

  @Test
  void aBadRecordedAidIsRefused(@TempDir Path dir) throws Exception {
    byte[] other = new byte[32];
    for (int i = 0; i < 32; i++) other[i] = (byte) i;
    String trimmed = FIXTURE_AID.substring(0, FIXTURE_AID.length() - 1);
    String[][] cases = {
      {"mismatch", "\"" + new Agent(other).aid() + "\"", "recorded aid does not match seed_hex"},
      {"short", "\"" + trimmed + "\"", "aid is malformed"},
      {"long", "\"" + FIXTURE_AID + "A\"", "aid is malformed"},
      {"wrong-alg", "\"" + FIXTURE_AID.replace("ed25519", "ed448") + "\"", "aid is malformed"},
      {"non-b64url", "\"" + trimmed + "=\"", "aid is malformed"},
      {"empty", "\"\"", "aid is malformed"},
      {"null", "null", "aid is malformed"},
      {"number", "42", "aid is malformed"},
      {"list", "[\"" + FIXTURE_AID + "\"]", "aid is malformed"},
    };
    for (String[] c : cases) {
      Path p = writeWithAid(dir, c[0], c[1]);
      IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
      assertEquals(c[2], e.getMessage(), c[0]);
    }
  }

  @Test
  void aMatchingRecordedAidLoads(@TempDir Path dir) throws Exception {
    Path p = writeWithAid(dir, "ok", "\"" + FIXTURE_AID + "\"");
    assertEquals(FIXTURE_AID, IdentityFile.load(p).aid());
  }

  @Test
  void theSharedAidFixtureLoadsWithItsRecordedAid() throws Exception {
    // Written by Python's create_identity_file (seam-sdk#274); the TS suite pins its bytes.
    Path p = AID_FIXTURE; // a 0600 copy: the checkout gives the committed file 0644
    JsonObject data = JsonParser.parseString(Files.readString(p)).getAsJsonObject();
    assertEquals(FIXTURE_AID, data.get("aid").getAsString());
    IdentityFile.LoadedIdentity loaded = IdentityFile.load(p);
    assertEquals(FIXTURE_AID, loaded.aid());
    assertEquals(FIXTURE_SEED_HEX, HexFormat.of().formatHex(loaded.agent().seed()));
    assertEquals("ap-clerk", loaded.agentId());
    assertEquals("acm\u00e9", loaded.tenant());
    assertEquals("seam.example:443", loaded.endpoint());
  }

  @Test
  void aLegacyFileWithoutAidLoadsUnchanged(@TempDir Path dir) throws Exception {
    Path p = dir.resolve("legacy.json");
    write0600(
        p,
        "{\"version\": 1, \"seed_hex\": \""
            + FIXTURE_SEED_HEX
            + "\", \"agent_id\": \"ap-clerk\", \"tenant\": \"acme\", \"endpoint\": \"seam.example:443\"}");
    assertEquals(FIXTURE_AID, IdentityFile.load(p).aid());
  }

  private static String seedHexOf(Path p) throws Exception {
    return JsonParser.parseString(Files.readString(p))
        .getAsJsonObject()
        .get("seed_hex")
        .getAsString();
  }

  // seam-sdk#274 (D-FACTS-API, D-LEGACY-AID, D-FACTS-CHECKS): the seed-free facts loader.

  // security-q1 P4: the loader refuses a group/other-accessible key file, and a git checkout gives
  // the committed fixtures 0644 — so every test loads a 0600 copy, never the checked-out file.
  private static final Path LEGACY_FIXTURE =
      privateCopy(Path.of("..", "ts", "tests", "fixtures", "identity_v1_python.json"));
  private static final Path AID_FIXTURE =
      privateCopy(Path.of("..", "ts", "tests", "fixtures", "identity_v1_aid_python.json"));

  private static Path privateCopy(Path src) {
    try {
      Path dir = Files.createTempDirectory("seam-id-fixtures-");
      dir.toFile().deleteOnExit();
      Path dst = dir.resolve(src.getFileName());
      Files.copy(src, dst);
      Files.setPosixFilePermissions(dst, PosixFilePermissions.fromString("rw-------"));
      dst.toFile().deleteOnExit();
      return dst;
    } catch (IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
  }

  /** Write a key file owner-only, explicitly — never depend on the umask. */
  static Path write0600(Path p, CharSequence text) throws IOException {
    Files.writeString(p, text);
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
    return p;
  }
  private static final Pattern HEX64 = Pattern.compile("[0-9a-fA-F]{64}");

  private static List<String> factsOf(IdentityFile.IdentityFacts f) {
    return List.of(f.agentId(), f.tenant(), f.endpoint(), f.aid());
  }

  private static List<String> factsOf(IdentityFile.LoadedIdentity l) {
    return List.of(l.agentId(), l.tenant(), l.endpoint(), l.aid());
  }

  @Test
  void identityFactsCarryNoSigningCapability() throws Exception {
    // Criterion 1: exactly the four string components; the rendering carries no seed.
    var components = IdentityFile.IdentityFacts.class.getRecordComponents();
    List<String> names = new ArrayList<>();
    for (var c : components) {
      assertEquals(String.class, c.getType(), c.getName());
      names.add(c.getName());
    }
    assertEquals(List.of("agentId", "tenant", "endpoint", "aid"), names);
    for (Path p : List.of(LEGACY_FIXTURE, AID_FIXTURE)) {
      String rendered = IdentityFile.loadFacts(p).toString();
      assertFalse(HEX64.matcher(rendered).find(), rendered);
      assertTrue(rendered.contains(FIXTURE_AID), rendered);
    }
  }

  @Test
  void aFileThatRecordsAidIsServedWithoutDecodingTheSeed() {
    // Criterion 2: the hooked decoder refuses; loadFacts never calls it on a file that records aid.
    Function<String, byte[]> saved = IdentityFile.seedDecoder;
    AtomicInteger calls = new AtomicInteger();
    IdentityFile.seedDecoder =
        hex -> {
          calls.incrementAndGet();
          throw new IllegalStateException("seed decoded");
        };
    try {
      assertEquals(
          List.of("ap-clerk", "acmé", "seam.example:443", FIXTURE_AID),
          factsOf(IdentityFile.loadFacts(AID_FIXTURE)));
      assertEquals(0, calls.get());
      IllegalStateException full =
          assertThrows(IllegalStateException.class, () -> IdentityFile.load(AID_FIXTURE));
      assertEquals("seed decoded", full.getMessage());
      assertEquals(1, calls.get());
      // A legacy file has no recorded aid, so deriving one necessarily decodes the seed.
      assertThrows(IllegalStateException.class, () -> IdentityFile.loadFacts(LEGACY_FIXTURE));
      assertEquals(2, calls.get());
    } finally {
      IdentityFile.seedDecoder = saved;
    }
  }

  @Test
  void identityFactsAgreeWithTheFullLoaderOnEveryField(@TempDir Path dir) throws Exception {
    // Criterion 4: legacy, recorded-aid, freshly created and adapters-shaped files.
    byte[] seed = new byte[32];
    for (int i = 0; i < 32; i++) seed[i] = (byte) i;
    Path partner = dir.resolve("partner.json");
    write0600(
        partner,
        "{\"version\": 1, \"seed_hex\": \""
            + HexFormat.of().formatHex(seed)
            + "\", \"agent_id\": \"qa-confirm\", \"tenant\": \"t1\", \"endpoint\": \"localhost:50051\","
            + " \"comment\": \"extra keys are ignored\"}");
    Path created = create(dir.resolve("created.json")).path();
    for (Path p : List.of(LEGACY_FIXTURE, AID_FIXTURE, created, partner)) {
      assertEquals(factsOf(IdentityFile.load(p)), factsOf(IdentityFile.loadFacts(p)), p.toString());
    }
    assertEquals(FIXTURE_AID, IdentityFile.loadFacts(LEGACY_FIXTURE).aid());
  }

  @Test
  void identityFactsFallBackToTheEnvPointer(@TempDir Path dir) {
    assumeTrue(System.getenv(IdentityFile.ENV_POINTER) == null, "SEAM_BOOTSTRAP_FILE is set");
    assertSameRefusal(null, null);
    IdentityFile.Created c = create(dir.resolve("id.json"));
    assertEquals(c.aid(), IdentityFile.loadFactsResolved(c.path()).aid());
  }

  @Test
  void aMismatchedRecordedAidIsAClaimToFactsAndARefusalToTheFullLoader(@TempDir Path dir)
      throws Exception {
    byte[] other = new byte[32];
    for (int i = 0; i < 32; i++) other[i] = (byte) i;
    String otherAid = new Agent(other).aid();
    Path p = writeWithAid(dir, "mismatch", "\"" + otherAid + "\"");
    assertEquals(otherAid, IdentityFile.loadFacts(p).aid());
    IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
    assertEquals("recorded aid does not match seed_hex", e.getMessage());
  }

  // Both loaders refuse with the same message; want null skips the exact-message check.
  private static void assertSameRefusal(Path p, String want) {
    IdentityFileError full = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
    IdentityFileError facts =
        assertThrows(IdentityFileError.class, () -> IdentityFile.loadFacts(p));
    assertEquals(full.getMessage(), facts.getMessage(), String.valueOf(p));
    if (want != null) assertEquals(want, full.getMessage(), String.valueOf(p));
  }

  @Test
  void bothLoadersRefuseABadFileIdentically(@TempDir Path dir) throws Exception {
    // Criterion 3 (D-FACTS-CHECKS).
    String seedLen = "seed_hex must be exactly 64 hex chars (a 32-byte Ed25519 seed)";
    String notHex = "seed_hex is not valid hex";
    String seed = "ab".repeat(32);
    String trimmed = FIXTURE_AID.substring(0, FIXTURE_AID.length() - 1);
    String[][] cases = {
      {"{\"version\": 2}", "bootstrap schema version 2 unsupported (want 1)"},
      {"{\"version\": 1, \"seed_hex\": \"ab\"}", seedLen},
      {"{\"version\": 1}", seedLen},
      {"{\"version\": 1, \"seed_hex\": 7}", seedLen},
      {"{\"version\": 1, \"seed_hex\": \"" + "zz".repeat(32) + "\"}", notHex},
      {"{\"version\": 1, \"seed_hex\": \"" + "00 ".repeat(21) + "0\"}", notHex},
      {"{\"version\": 1, \"seed_hex\": \"" + "00".repeat(31) + "  \"}", notHex},
      {"{\"version\": 1, \"seed_hex\": \"0x" + "00".repeat(31) + "\"}", notHex},
      {
        "{\"version\": 1, \"seed_hex\": \"" + seed + "\", \"agent_id\": \"a\", \"tenant\": \"t\"}",
        "bootstrap file missing required field(s): endpoint"
      },
      {
        "{\"version\": 1, \"seed_hex\": \"" + seed + "\"}",
        "bootstrap file missing required field(s): agent_id, tenant, endpoint"
      },
      {"[1, 2]", null},
      {"{not json", null},
    };
    int i = 0;
    for (String[] c : cases) {
      Path p = dir.resolve("bad" + i++ + ".json");
      write0600(p, c[0]);
      assertSameRefusal(p, c[1]);
    }
    for (String aid : List.of("\"" + trimmed + "\"", "\"\"", "null", "42")) {
      assertSameRefusal(writeWithAid(dir, "aid" + i++, aid), "aid is malformed");
    }
    Path missing = dir.resolve("nope.json");
    assertSameRefusal(missing, "bootstrap file not found: " + missing);
  }

  // ── security-q1 P4: a key file accessible by group or others is refused ──────────────────────

  private static Path permFile(Path dir, String perms) throws IOException {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
    Path p = write0600(dir.resolve("perm.json"), Files.readString(AID_FIXTURE));
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(perms)); // never the umask
    return p;
  }

  private static String permMessage(Path p, String mode) {
    return "bootstrap file "
        + p
        + " is accessible by group or others (mode "
        + mode
        + "); it holds a private key — run: chmod 600 "
        + p;
  }

  @Test
  void groupOrOtherAccessibleKeyFileIsRefusedByBothLoaders(@TempDir Path dir) throws Exception {
    String[][] cases = {
      {"rw-r--r--", "0644"}, {"rw-r-----", "0640"}, {"rw--w----", "0620"}, {"rw----r--", "0604"},
      {"rw-rw----", "0660"}, {"rw-rw-rw-", "0666"}, {"rwx---r--", "0704"},
    };
    for (String[] c : cases) {
      Path p = permFile(Files.createTempDirectory(dir, "m"), c[0]);
      IdentityFileError full = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
      assertEquals(permMessage(p, c[1]), full.getMessage());
      IdentityFileError facts =
          assertThrows(IdentityFileError.class, () -> IdentityFile.loadFacts(p));
      assertEquals(permMessage(p, c[1]), facts.getMessage());
    }
  }

  @Test
  void the0644MessageIsThePinnedLiteral(@TempDir Path dir) throws Exception {
    Path p = permFile(dir, "rw-r--r--");
    IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load(p));
    assertEquals(
        "bootstrap file "
            + p
            + " is accessible by group or others (mode 0644); it holds a private key — run: chmod 600 "
            + p,
        e.getMessage());
  }

  @Test
  void ownerOnlyKeyFileLoads(@TempDir Path dir) throws Exception {
    for (String perms : List.of("rw-------", "r--------")) {
      Path p = permFile(Files.createTempDirectory(dir, "m"), perms);
      assertEquals(FIXTURE_AID, IdentityFile.load(p).aid());
      assertEquals(FIXTURE_AID, IdentityFile.loadFacts(p).aid());
    }
  }

  @Test
  void aSymlinkIsJudgedByItsTarget(@TempDir Path dir) throws Exception {
    Path target = permFile(dir, "rw-r--r--");
    Path link = Files.createSymbolicLink(dir.resolve("link.json"), target);
    IdentityFileError e = assertThrows(IdentityFileError.class, () -> IdentityFile.load(link));
    assertEquals(permMessage(link, "0644"), e.getMessage());
    Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
    assertEquals(FIXTURE_AID, IdentityFile.load(link).aid());
  }

  @Test
  void theLibpqRule() {
    int[][] cases = { // mode, uid, refused
      {0600, 1000, 0}, {0400, 1000, 0}, {0640, 1000, 1}, {0440, 1000, 1}, {0604, 1000, 1},
      {0440, 0, 0}, // k8s Secret under fsGroup: 0440 root:fsGroup
      {0640, 0, 0}, {0660, 0, 1}, {0644, 0, 1}, {0444, 0, 1},
    };
    for (int[] c : cases) {
      assertEquals(
          c[2] == 1,
          IdentityFile.keyFileModeProblem(c[0], c[1]),
          String.format("mode %04o uid %d", c[0], c[1]));
    }
  }
}
