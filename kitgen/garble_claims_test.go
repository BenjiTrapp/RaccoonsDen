package main

import (
	"os"
	"strings"
	"testing"
)

// What kitgen TELLS the operator about garble has to match what garble does.
//
// Three overclaims lived here at once and contradicted each other inside the
// same tool:
//
//   - `--garble-literals` was described as "ENCRYPT string literals". It is an
//     obfuscating source transform, and garble's own README says it "can be
//     reversed given enough effort". An operator reading "encrypted" assumes
//     confidentiality.
//   - the same transform was called "every string literal", while garble's
//     internal/literals skips anything under MinSize=8 bytes or over
//     MaxSize=2 KiB and cannot touch const declarations at all, because the
//     compiler folds those before garble sees them.
//   - `--garble` was advertised as obfuscating "symbol names + string
//     literals", while the build-summary two screens later correctly says
//     literals stay plaintext without --garble-literals. Both sentences shipped.
//
// This reads the source rather than running the binary, because printUsage
// writes to stdout from a main package and the point is the claim, not the
// plumbing.
func TestTheGarbleClaimsDoNotPromiseEncryption(t *testing.T) {
	src := readKitgenSources(t)

	// "encrypt" in the same breath as a literal is the specific wrong word.
	for _, line := range strings.Split(src, "\n") {
		// PRINTED LINES ONLY. This guard is about what reaches the operator,
		// so it looks at fmt.Print* calls rather than at every line mentioning
		// a literal. Two earlier versions fired on the fix itself: first on my
		// corrected text "not encryption", then on the comment that QUOTES the
		// old wrong wording in order to explain why it was wrong. A test that
		// fails on its own remedy is worse than no test.
		if !strings.Contains(line, "fmt.Print") {
			continue
		}
		l := strings.ToLower(line)
		if !strings.Contains(l, "literal") {
			continue
		}
		if strings.Contains(l, "not encryption") {
			continue
		}
		if strings.Contains(l, "encrypt") && !strings.Contains(l, "not encrypt") {
			t.Errorf("a literal is described with \"encrypt\":\n  %s\n"+
				"garble's -literals is an obfuscating transform its own README calls reversible "+
				"\"given enough effort\". Saying \"encrypted\" invites an operator to treat it as "+
				"confidentiality.", strings.TrimSpace(line))
		}
		// "every literal" is false by garble's own size limits.
		if strings.Contains(l, "every string literal") {
			t.Errorf("a literal transform is described as covering \"every string literal\":\n  %s\n"+
				"garble skips <8 bytes (MinSize), >2 KiB (MaxSize) and const declarations.",
				strings.TrimSpace(line))
		}
	}
}

// And the limits must actually be stated where the operator chooses the flag,
// not only in a comment for whoever reads the source.
func TestTheOperatorIsToldWhatLiteralsMisses(t *testing.T) {
	src := readKitgenSources(t)
	i := strings.Index(src, "--garble-literals  ")
	if i < 0 {
		t.Fatal("no --garble-literals entry in the usage text")
	}
	seg := strings.Join(strings.Fields(src[i:i+1200]), " ")
	for _, want := range []string{
		"under 8",            // MinSize
		"2 KiB",              // MaxSize
		"const declarations", // compile-time folding
		"given enough effort",
	} {
		if !strings.Contains(seg, want) {
			t.Errorf("the --garble-literals help does not mention %q, so the operator cannot "+
				"tell what the flag leaves readable", want)
		}
	}
}

// -tiny does NOT obfuscate literals, and the usage text used to claim it did.
func TestThePlainGarbleFlagDoesNotClaimLiterals(t *testing.T) {
	src := readKitgenSources(t)
	i := strings.Index(src, "--garble           ")
	if i < 0 {
		t.Fatal("no --garble entry in the usage text")
	}
	seg := strings.Join(strings.Fields(src[i:i+700]), " ")
	if strings.Contains(seg, "names + string literals") {
		t.Error("--garble is advertised as obfuscating string literals. It passes -tiny only; " +
			"literals stay plaintext, which the build summary already says correctly.")
	}
	if !strings.Contains(seg, "PLAINTEXT") {
		t.Error("--garble does not state that literals stay plaintext, so an operator who skips " +
			"--garble-literals does not learn what they kept")
	}
}

func readKitgenSources(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, f := range []string{"main.go", "builder.go"} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		b.Write(data)
		b.WriteString("\n")
	}
	return b.String()
}
