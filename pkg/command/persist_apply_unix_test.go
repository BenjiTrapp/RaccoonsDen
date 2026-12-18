//go:build unix

package command

import "testing"

// These three tests were split out of persist_apply_test.go (which otherwise
// carries NO build tag) because each asserts an exact, /-separated Linux
// TARGET path as its expected return value — e.g.
// "/etc/systemd/system/foo.service" or "/home/op/.bashrc" — against
// scopeAndNameFromUnitPath / shellProfilePath / shellProfileFromPath.
//
// Those helpers live in the untagged persist_apply.go, but their only real
// caller in each case is a //go:build linux file
// (execFamilies["systemd-unit"] and execFamilies["shell-profile"] are both
// registered exclusively in persist_apply_linux.go): nothing on any other
// platform, including Windows, can ever reach them. The paths these tests
// check are therefore always Linux target paths — paths the Linux implant
// would write on the Linux host it is running on — never a path on
// whatever OS happens to be running the test binary itself.
//
// On Windows the untagged home would have run these as part of `go test
// ./pkg/command/`, where they fail for a reason that has nothing to do with
// the code: Windows test infra does not change what Linux's shell-profile
// or systemd-unit paths look like, but the three tests below were comparing
// a hardcoded "/"-separated literal against... that same literal, unmodified
// (shellProfilePath and friends never touch filepath.Join — they return
// Linux-shaped strings unconditionally). The failure measured on a real
// Windows 11 ARM64 host was real, not hypothetical, and simply reflects
// these tests running somewhere they can never be exercised in production
// and were never meant to assert anything OS-dependent in the first place.
// `unix` (rather than `!windows`, which this package also uses elsewhere)
// is deliberate: these paths assume a Unix-shaped filesystem root and a
// POSIX-style $HOME, which plan9 and js/wasm — the other platforms `!windows`
// would still include — do not have either.
//
// Each test's refusal-only sibling (which checks err != nil and never a
// literal path) stayed in persist_apply_test.go and still runs on every
// platform, Windows included.

// TestScopeAndNameFromUnitPathAcceptsTheTwoKnownDirectories is the happy
// path scopeAndNameFromUnitPath never had a test for: a locator revert was
// actually given, under either of the two directories apply ever writes to.
func TestScopeAndNameFromUnitPathAcceptsTheTwoKnownDirectories(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	cases := []struct {
		locator, wantScope, wantName string
	}{
		{"/etc/systemd/system/foo.service", "system", "foo"},
		{"/home/op/.config/systemd/user/bar.service", "user", "bar"},
	}
	for _, c := range cases {
		scope, name, err := scopeAndNameFromUnitPath(c.locator)
		if err != nil {
			t.Fatalf("%s: %v", c.locator, err)
		}
		if scope != c.wantScope || name != c.wantName {
			t.Errorf("%s: got (%s, %s), want (%s, %s)", c.locator, scope, name, c.wantScope, c.wantName)
		}
	}
}

func TestShellProfilePathAcceptsBashrcAndZshrcAndRefusesProfileD(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	cases := map[string]string{
		"bashrc": "/home/op/.bashrc",
		"zshrc":  "/home/op/.zshrc",
	}
	for profile, want := range cases {
		got, err := shellProfilePath(profile)
		if err != nil {
			t.Fatalf("shellProfilePath(%q): %v", profile, err)
		}
		if got != want {
			t.Errorf("shellProfilePath(%q) = %q, want %q", profile, got, want)
		}
	}
	if _, err := shellProfilePath("profile-d"); err == nil {
		t.Error("shellProfilePath(\"profile-d\") accepted — this family produces slots only, " +
			"not the discrete new-file artefact profile-d actually needs")
	}
}

// TestShellProfileFromPathAcceptsTheTwoKnownFiles is the happy path
// shellProfileFromPath never had a test for: the two locators apply ever
// produces.
func TestShellProfileFromPathAcceptsTheTwoKnownFiles(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	cases := map[string]string{
		"/home/op/.bashrc": "bashrc",
		"/home/op/.zshrc":  "zshrc",
	}
	for locator, want := range cases {
		got, err := shellProfileFromPath(locator)
		if err != nil {
			t.Fatalf("%s: %v", locator, err)
		}
		if got != want {
			t.Errorf("shellProfileFromPath(%q) = %q, want %q", locator, got, want)
		}
	}
}
