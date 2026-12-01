package identity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// security-q1 P4: the loader refuses a group/other-accessible key file, and a git checkout gives the
// committed fixtures 0644 — so every test loads a 0600 copy, never the checked-out file itself.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "seam-id-fixtures-")
	if err != nil {
		panic(err)
	}
	privateCopy := func(src string) string {
		raw, err := os.ReadFile(src)
		if err != nil {
			panic(err)
		}
		dst := filepath.Join(dir, filepath.Base(src))
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			panic(err)
		}
		if err := os.Chmod(dst, 0o600); err != nil {
			panic(err)
		}
		return dst
	}
	legacyFixture = privateCopy(legacyFixture)
	aidFixture = privateCopy(aidFixture)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func permFile(t *testing.T, mode fs.FileMode) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX mode bits")
	}
	raw, err := os.ReadFile(aidFixture)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "perm.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // explicit — never rely on the umask
		t.Fatal(err)
	}
	return p
}

func permMessage(p string, mode string) string {
	return fmt.Sprintf("bootstrap file %s is accessible by group or others (mode %s); it holds a private key — run: chmod 600 %s", p, mode, p)
}

func TestGroupOrOtherAccessibleKeyFileIsRefused(t *testing.T) {
	loaders := map[string]func(string) error{
		"LoadIdentityFile":  func(p string) error { _, err := LoadIdentityFile(p); return err },
		"LoadIdentityFacts": func(p string) error { _, err := LoadIdentityFacts(p); return err },
	}
	for _, mode := range []fs.FileMode{0o644, 0o640, 0o620, 0o604, 0o660, 0o666, 0o704} {
		for name, load := range loaders {
			t.Run(fmt.Sprintf("%s/%04o", name, uint32(mode)), func(t *testing.T) {
				p := permFile(t, mode)
				err := load(p)
				var ife *IdentityFileError
				if !errors.As(err, &ife) {
					t.Fatalf("want IdentityFileError, got %v", err)
				}
				if want := permMessage(p, fmt.Sprintf("%04o", uint32(mode))); err.Error() != want {
					t.Fatalf("message\n got %q\nwant %q", err.Error(), want)
				}
			})
		}
	}
}

func TestThe0644MessageIsThePinnedLiteral(t *testing.T) {
	p := permFile(t, 0o644)
	_, err := LoadIdentityFile(p)
	want := "bootstrap file " + p + " is accessible by group or others (mode 0644); it holds a private key — run: chmod 600 " + p
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
}

func TestOwnerOnlyKeyFileLoads(t *testing.T) {
	for _, mode := range []fs.FileMode{0o600, 0o400} {
		p := permFile(t, mode)
		if l, err := LoadIdentityFile(p); err != nil || l.AID() != fixtureAID {
			t.Fatalf("%04o: %v", uint32(mode), err)
		}
		if f, err := LoadIdentityFacts(p); err != nil || f.AID != fixtureAID {
			t.Fatalf("%04o facts: %v", uint32(mode), err)
		}
	}
}

func TestASymlinkIsJudgedByItsTarget(t *testing.T) {
	target := permFile(t, 0o644)
	link := filepath.Join(filepath.Dir(target), "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFile(link); err == nil || err.Error() != permMessage(link, "0644") {
		t.Fatalf("got %v", err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := LoadIdentityFile(link); err != nil || l.AID() != fixtureAID {
		t.Fatal(err)
	}
}

func TestTheLibpqRule(t *testing.T) {
	for _, c := range []struct {
		mode    fs.FileMode
		uid     uint32
		refused bool
	}{
		{0o600, 1000, false},
		{0o400, 1000, false},
		{0o640, 1000, true},
		{0o440, 1000, true},
		{0o604, 1000, true},
		{0o440, 0, false}, // k8s Secret under fsGroup: 0440 root:fsGroup
		{0o640, 0, false},
		{0o660, 0, true},
		{0o644, 0, true},
		{0o444, 0, true},
	} {
		if got := keyFileModeProblem(c.mode, c.uid); got != c.refused {
			t.Errorf("mode %04o uid %d: got %v want %v", uint32(c.mode), c.uid, got, c.refused)
		}
	}
}
