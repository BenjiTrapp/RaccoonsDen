//go:build smbit

// Package lateral's SMB integration test drives the real go-smb2 client against
// a live Samba server, exercising the code paths the offline unit tests cannot:
// TCP dial + NTLMv2 session setup, NetShareEnumAll, Mount/ReadDir recursion and
// file reads. It is gated behind the `smbit` build tag so it never runs during
// the default `go test ./...` regression — run it explicitly with:
//
//	go test -tags smbit ./pkg/lateral/ -run Integration_SMB -v
//
// or via scripts/test/smb-integration-test.sh. The test spins up its own
// dperson/samba container (modelled on demos/live-mesh/docker-live-demo.sh), seeds a
// share with known files, and tears the container down on completion. It skips
// (rather than fails) when Docker is unavailable so a tag-on build without a
// daemon degrades gracefully.
package lateral

import (
	"context"
	"encoding/binary"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

const (
	smbITImage     = "dperson/samba"
	smbITContainer = "rd-smb-integration-test"
	smbITHostPort  = 4457 // host port mapped to the container's 445
	smbITUser      = "raccoon"
	smbITPass      = "Passw0rd!"
	smbITShare     = "loot"
)

// dockerBin resolves the docker CLI. The user's shell aliases `docker` to
// `sudo docker`, but the raw binary at this path needs no privilege escalation
// under Docker Desktop, so exec.Command uses it directly.
func dockerBin(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/opt/homebrew/bin/docker", "docker"} {
		if resolved, err := exec.LookPath(p); err == nil {
			return resolved
		}
	}
	t.Skip("docker CLI not found; skipping SMB integration test")
	return ""
}

// ntHashOf computes the NTLM NT hash (MD4 of the UTF-16LE password) so the
// pass-the-hash path can be exercised against the same account the container
// authenticates with a plaintext password.
func ntHashOf(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[i*2:], r)
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

// startSamba launches the Samba container, seeds a known file tree, and returns
// a teardown func. It fails the test (not skips) once Docker is confirmed
// present but the container will not come up, since that is a real regression.
func startSamba(ctx context.Context, t *testing.T, docker string) func() {
	t.Helper()

	// Clear any leftover container from a previous aborted run.
	_ = exec.Command(docker, "rm", "-f", smbITContainer).Run()

	run := exec.CommandContext(ctx, docker, "run", "-d",
		"--name", smbITContainer,
		"-p", "127.0.0.1:"+itoa(smbITHostPort)+":445",
		smbITImage,
		"-u", smbITUser+";"+smbITPass,
		// name;path;browsable;readonly;guest;users
		"-s", smbITShare+";/share;yes;no;no;"+smbITUser,
		"-g", "server min protocol = SMB2",
	)
	if out, err := run.CombinedOutput(); err != nil {
		t.Skipf("cannot start samba container (docker daemon unavailable?): %v\n%s", err, out)
	}
	teardown := func() {
		_ = exec.Command(docker, "rm", "-f", smbITContainer).Run()
	}

	// Seed a known tree: a top-level file plus a nested secret, world-readable
	// so the mapped samba user can read regardless of uid mapping.
	seed := exec.CommandContext(ctx, docker, "exec", smbITContainer, "sh", "-c",
		`mkdir -p /share/secrets && `+
			`printf 'top-secret-content' > /share/readme.txt && `+
			`printf 'KEEPASSDB' > /share/secrets/passwords.kdbx && `+
			`printf 'notes' > /share/secrets/notes.txt && `+
			`chmod -R 0777 /share`)
	// smbd may take a moment to create /share on first share export; retry the
	// seed a few times before giving up.
	var seedErr error
	for i := 0; i < 10; i++ {
		if out, err := seed.CombinedOutput(); err == nil {
			seedErr = nil
			break
		} else {
			seedErr = err
			_ = out
		}
		time.Sleep(500 * time.Millisecond)
		seed = exec.CommandContext(ctx, docker, "exec", smbITContainer, "sh", "-c",
			`mkdir -p /share/secrets && `+
				`printf 'top-secret-content' > /share/readme.txt && `+
				`printf 'KEEPASSDB' > /share/secrets/passwords.kdbx && `+
				`printf 'notes' > /share/secrets/notes.txt && `+
				`chmod -R 0777 /share`)
	}
	if seedErr != nil {
		teardown()
		t.Fatalf("seeding share failed: %v", seedErr)
	}

	// Wait for the SMB service to accept authenticated sessions by polling with
	// the real client, up to ~30s.
	creds := SMBCreds{User: smbITUser, Password: smbITPass}
	ready := false
	for i := 0; i < 60; i++ {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := SMBEnumShares(cctx, "127.0.0.1", smbITHostPort, creds)
		cancel()
		if err == nil {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		teardown()
		t.Fatal("samba container never became ready for SMB sessions")
	}
	return teardown
}

// itoa avoids pulling strconv into the test's tight helper surface.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestIntegration_SMB_RealRoundtrip drives every public SMB entry point against
// a live server: share enumeration, non-recursive listing, recursive pattern
// search, text preview, raw download, and pass-the-hash authentication.
func TestIntegration_SMB_RealRoundtrip(t *testing.T) {
	docker := dockerBin(t)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	teardown := startSamba(ctx, t, docker)
	defer teardown()

	const host = "127.0.0.1"
	pw := SMBCreds{User: smbITUser, Password: smbITPass}

	t.Run("EnumShares", func(t *testing.T) {
		shares, err := SMBEnumShares(ctx, host, smbITHostPort, pw)
		if err != nil {
			t.Fatalf("SMBEnumShares: %v", err)
		}
		if !contains(shares, smbITShare) {
			t.Fatalf("shares = %v, want to contain %q", shares, smbITShare)
		}
	}) // uses contains() from deploy_test.go (same package)

	t.Run("ListRoot", func(t *testing.T) {
		entries, err := SMBList(ctx, host, smbITHostPort, pw, smbITShare, "")
		if err != nil {
			t.Fatalf("SMBList: %v", err)
		}
		var sawReadme, sawSecretsDir bool
		for _, e := range entries {
			switch e.Path {
			case "readme.txt":
				sawReadme = true
				if e.IsDir || e.Size != int64(len("top-secret-content")) {
					t.Errorf("readme.txt entry wrong: %+v", e)
				}
			case "secrets":
				sawSecretsDir = true
				if !e.IsDir {
					t.Errorf("secrets should be a directory: %+v", e)
				}
			}
		}
		if !sawReadme || !sawSecretsDir {
			t.Fatalf("root listing missing entries: %+v", entries)
		}
	})

	t.Run("SearchPattern", func(t *testing.T) {
		hits, err := SMBSearch(ctx, host, smbITHostPort, pw, SearchOptions{Pattern: "*.kdbx"})
		if err != nil {
			t.Fatalf("SMBSearch: %v", err)
		}
		if len(hits) != 1 || hits[0].Path != "secrets/passwords.kdbx" || hits[0].Share != smbITShare {
			t.Fatalf("*.kdbx search = %+v, want single secrets/passwords.kdbx on %q", hits, smbITShare)
		}
	})

	t.Run("SearchSubstringRecursive", func(t *testing.T) {
		// "notes" is a case-insensitive substring, matching the nested file.
		hits, err := SMBSearch(ctx, host, smbITHostPort, pw, SearchOptions{Pattern: "notes", Shares: []string{smbITShare}})
		if err != nil {
			t.Fatalf("SMBSearch: %v", err)
		}
		if len(hits) != 1 || hits[0].Path != "secrets/notes.txt" {
			t.Fatalf("substring search = %+v, want secrets/notes.txt", hits)
		}
	})

	t.Run("Cat", func(t *testing.T) {
		content, err := SMBCat(ctx, host, smbITHostPort, pw, smbITShare, "readme.txt", 4096)
		if err != nil {
			t.Fatalf("SMBCat: %v", err)
		}
		if content != "top-secret-content" {
			t.Fatalf("cat = %q, want top-secret-content", content)
		}
	})

	t.Run("Get", func(t *testing.T) {
		data, err := SMBGet(ctx, host, smbITHostPort, pw, smbITShare, "secrets/passwords.kdbx", 4096)
		if err != nil {
			t.Fatalf("SMBGet: %v", err)
		}
		if string(data) != "KEEPASSDB" {
			t.Fatalf("get = %q, want KEEPASSDB", data)
		}
	})

	t.Run("Stat", func(t *testing.T) {
		e, err := SMBStat(ctx, host, smbITHostPort, pw, smbITShare, "secrets/notes.txt")
		if err != nil {
			t.Fatalf("SMBStat: %v", err)
		}
		if e.IsDir || e.Size != int64(len("notes")) {
			t.Errorf("stat notes.txt = %+v, want file size %d", e, len("notes"))
		}
		d, err := SMBStat(ctx, host, smbITHostPort, pw, smbITShare, "secrets")
		if err != nil {
			t.Fatalf("SMBStat dir: %v", err)
		}
		if !d.IsDir {
			t.Errorf("stat secrets = %+v, want a directory", d)
		}
	})

	t.Run("DirSize", func(t *testing.T) {
		// secrets/ holds passwords.kdbx ("KEEPASSDB"=9) + notes.txt ("notes"=5).
		total, files, err := SMBDirSize(ctx, host, smbITHostPort, pw, smbITShare, "secrets")
		if err != nil {
			t.Fatalf("SMBDirSize: %v", err)
		}
		if files != 2 || total != int64(len("KEEPASSDB")+len("notes")) {
			t.Errorf("du secrets = %d bytes / %d files, want %d/2", total, files, len("KEEPASSDB")+len("notes"))
		}
	})

	t.Run("PutMkdirRenameRemove", func(t *testing.T) {
		// Scope guard permitting the loopback target (write ops are gated).
		guard, err := NewScopeGuard([]string{host})
		if err != nil {
			t.Fatalf("NewScopeGuard: %v", err)
		}
		payload := "uploaded-by-integration-test"

		// mkdir a fresh subtree, then put a file into it.
		if err := SMBMkdir(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner", guard); err != nil {
			t.Fatalf("SMBMkdir: %v", err)
		}
		n, err := SMBPut(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner/tool.bin", strings.NewReader(payload), guard)
		if err != nil {
			t.Fatalf("SMBPut: %v", err)
		}
		if n != int64(len(payload)) {
			t.Errorf("put wrote %d bytes, want %d", n, len(payload))
		}
		// Read it back to confirm the bytes round-trip.
		got, err := SMBCat(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner/tool.bin", 4096)
		if err != nil {
			t.Fatalf("SMBCat after put: %v", err)
		}
		if got != payload {
			t.Errorf("round-trip = %q, want %q", got, payload)
		}

		// rename within the share.
		if err := SMBRename(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner/tool.bin", "drop/inner/renamed.bin", guard); err != nil {
			t.Fatalf("SMBRename: %v", err)
		}
		if _, err := SMBStat(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner/renamed.bin"); err != nil {
			t.Errorf("stat renamed.bin: %v", err)
		}

		// out-of-scope write must be refused (default-deny) before any dial.
		deny, _ := NewScopeGuard([]string{"192.0.2.0/24"}) // TEST-NET, not our host
		if _, err := SMBPut(ctx, host, smbITHostPort, pw, smbITShare, "drop/nope.bin", strings.NewReader("x"), deny); err == nil {
			t.Error("out-of-scope SMBPut should be denied, got nil error")
		}

		// remove the file, then the (now-recursive) tree; leave-no-trace.
		if err := SMBRemove(ctx, host, smbITHostPort, pw, smbITShare, "drop/inner/renamed.bin", guard); err != nil {
			t.Fatalf("SMBRemove: %v", err)
		}
		if err := SMBRemoveDir(ctx, host, smbITHostPort, pw, smbITShare, "drop", true, guard); err != nil {
			t.Fatalf("SMBRemoveDir recursive: %v", err)
		}
		if _, err := SMBStat(ctx, host, smbITHostPort, pw, smbITShare, "drop"); err == nil {
			t.Error("drop/ should be gone after recursive remove")
		}
	})

	t.Run("PassTheHash", func(t *testing.T) {
		ph := SMBCreds{User: smbITUser, Hash: ntHashOf(smbITPass)}
		shares, err := SMBEnumShares(ctx, host, smbITHostPort, ph)
		if err != nil {
			t.Fatalf("pass-the-hash SMBEnumShares: %v", err)
		}
		if !contains(shares, smbITShare) {
			t.Fatalf("pass-the-hash shares = %v, want to contain %q", shares, smbITShare)
		}
	})

	t.Run("BadCredentialsRejected", func(t *testing.T) {
		bad := SMBCreds{User: smbITUser, Password: "wrong-password"}
		if _, err := SMBEnumShares(ctx, host, smbITHostPort, bad); err == nil {
			t.Fatal("expected authentication failure with wrong password, got nil error")
		} else if !strings.Contains(err.Error(), "session setup") {
			t.Logf("auth failure surfaced as: %v", err) // still a failure, just log the shape
		}
	})
}
