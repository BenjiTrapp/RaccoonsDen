package evasion

// Import and export of the malleable C2 profile language.
//
// The fixtures below are OURS — written to exercise the constructs, not copied
// from anybody's profile collection. During development the parser was also run
// against eight real community-style profiles (Slack, Amazon CDN, Google APIs,
// OneDrive, jQuery CDN, GitHub API, Outlook/O365, Cloudflare Workers) and parsed
// all eight; those files are not committed.
//
// The property that matters most here is NEGATIVE: nothing may be dropped
// silently. A profile that imports with a green tick while discarding the
// transform blocks that made it convincing would be a lie, so the tests assert
// that each one is reported BY NAME with a reason.

import (
	"strings"
	"testing"
)

// slackish exercises every construct the language uses: global sets, a
// certificate block, a URI rotation set, client headers, a metadata transform,
// a server block with an output transform, a POST section with id+output, an
// escaped-quote string, a comment, and a Beacon-internals directive.
const slackish = `# A cover profile for the tests.
set sleeptime "30000";
set jitter    "40";
set useragent "Testbot 1.0 (+https://example.invalid/robots)";
set host_stage "false";
set spawnto_x64 "%windir%\\sysnative\\dllhost.exe";

https-certificate {
    set CN   "hooks.example.invalid";
    set O    "Example Technologies";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/api/conversations.history /api/channels.info /api/users.list";

    client {
        header "Accept" "application/json";
        header "Accept-Charset" "utf-8";

        metadata {
            base64url;
            prepend "xoxb-";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        output {
            mask;
            base64;
            prepend "{\"ok\":true,\"messages\":[{\"text\":\"";
            append "\"}]}";
            print;
        }
    }
}

http-post {
    set uri "/api/chat.postMessage /api/files.upload";
    client {
        header "Content-Type" "application/json; charset=utf-8";
        id {
            base64url;
            parameter "channel";
        }
        output {
            mask;
            base64;
            print;
        }
    }
}

post-ex {
    set spawnto_x86 "%windir%\\syswow64\\rundll32.exe";
}
`

func noteFor(notes []MalleableNote, substr string) *MalleableNote {
	for i := range notes {
		if strings.Contains(notes[i].Directive, substr) {
			return &notes[i]
		}
	}
	return nil
}

func TestImportTakesTheIdentityLayer(t *testing.T) {
	imp, err := ImportMalleable(slackish)
	if err != nil {
		t.Fatalf("ImportMalleable: %v", err)
	}
	n := imp.Network

	if n.UserAgent != "Testbot 1.0 (+https://example.invalid/robots)" {
		t.Errorf("user_agent = %q", n.UserAgent)
	}
	if n.TLSMimicSNI != "hooks.example.invalid" {
		t.Errorf("tls_mimic_sni = %q; the certificate CN is the hostname the profile "+
			"pretends to be", n.TLSMimicSNI)
	}
	// The URI rotation set is exactly what endpoints is for.
	want := []string{"/api/conversations.history", "/api/channels.info", "/api/users.list"}
	if strings.Join(n.Endpoints, " ") != strings.Join(want, " ") {
		t.Errorf("endpoints = %v, want %v", n.Endpoints, want)
	}
	// Cobalt Strike jitters DOWNWARD from sleeptime: 30000 ±40% is [18000, 30000].
	if n.PollMinMs != 18000 || n.PollMaxMs != 30000 {
		t.Errorf("fence = [%d, %d]ms, want [18000, 30000] — CS jitter is a downward "+
			"percentage of sleeptime, not a symmetric band", n.PollMinMs, n.PollMaxMs)
	}
	if n.Headers["Accept"] != "application/json" || n.Headers["Accept-Charset"] != "utf-8" {
		t.Errorf("http-get client headers were not taken: %v", n.Headers)
	}
	// poll_url has no source in the language; deriving it is an inference and
	// must be labelled as one.
	if n.PollURL != "https://hooks.example.invalid/api/conversations.history" {
		t.Errorf("poll_url = %q", n.PollURL)
	}
	if note := noteFor(imp.Mapped, "poll_url"); note == nil {
		t.Error("the derived poll_url is not in Mapped")
	} else if !strings.Contains(note.Why, "INFERENCE") {
		t.Errorf("the derived poll_url does not say it is an inference: %s", note.Why)
	}
	// The lossy cadence translation must be stated, not performed quietly.
	if note := noteFor(imp.Mapped, "sleeptime"); note == nil {
		t.Error("the cadence translation is not recorded")
	} else if !strings.Contains(note.Why, "DOWNWARD") {
		t.Errorf("the cadence note does not explain the direction: %s", note.Why)
	}
}

// THE test. Every construct the language has and this transport does not must
// come back named, with a reason — never dropped.
func TestNothingIsDroppedSilently(t *testing.T) {
	imp, err := ImportMalleable(slackish)
	if err != nil {
		t.Fatalf("ImportMalleable: %v", err)
	}

	for _, tc := range []struct{ directive, mustSay string }{
		// The transform language is the heart of a malleable profile and has no
		// equivalent here. If this ever stops being reported, the import starts
		// lying about what it reproduced.
		{"http-get.client.metadata", "transform language"},
		{"http-post.client.id", "transform language"},
		{"http-post.client.output", "transform language"},
		// The team server shapes its responses from the profile; this console's
		// responses are not profile-driven.
		{"http-get.server", "not profile-driven"},
		// POST URIs are deliberately NOT folded into endpoints.
		{"http-post set uri", "405"},
		// Certificate fields other than CN.
		{"https-certificate set O", "does not issue"},
		{"https-certificate set VALIDITY", "does not issue"},
	} {
		note := noteFor(imp.Unmapped, tc.directive)
		if note == nil {
			t.Errorf("%s is not reported as unmapped — it was dropped silently", tc.directive)
			continue
		}
		if !strings.Contains(note.Why, tc.mustSay) {
			t.Errorf("%s is reported but its reason does not mention %q: %s",
				tc.directive, tc.mustSay, note.Why)
		}
	}

	// The metadata block's CONTENT must survive into the report, or the operator
	// cannot see what they would have to rebuild by hand.
	if note := noteFor(imp.Unmapped, "http-get.client.metadata"); note != nil {
		for _, want := range []string{"base64url", "xoxb-", "Authorization"} {
			if !strings.Contains(note.Detail, want) {
				t.Errorf("the metadata report lost %q: %s", want, note.Detail)
			}
		}
	}
}

// Beacon internals are NOT gaps in this translator: they describe a Cobalt
// Strike beacon, and this is not one. Filing them as "unmapped" would inflate
// the gap list and bury the real losses.
func TestBeaconInternalsAreIgnoredNotReportedAsGaps(t *testing.T) {
	imp, err := ImportMalleable(slackish)
	if err != nil {
		t.Fatalf("ImportMalleable: %v", err)
	}
	for _, d := range []string{"spawnto_x64", "host_stage", "post-ex"} {
		if noteFor(imp.Ignored, d) == nil {
			t.Errorf("%s is not in Ignored", d)
		}
		if noteFor(imp.Unmapped, d) != nil {
			t.Errorf("%s is filed as a GAP; it describes a Beacon, not a missing feature", d)
		}
	}
	for _, note := range imp.Ignored {
		if note.Why == "" {
			t.Errorf("%s was ignored without saying why", note.Directive)
		}
	}
	if !strings.Contains(imp.Coverage, "Beacon internals") {
		t.Errorf("the coverage line does not separate internals from gaps: %q", imp.Coverage)
	}
}

func TestLexerHandlesTheAwkwardParts(t *testing.T) {
	// Escaped quotes inside a prepend are routine — a JSON wrapper is full of
	// them — and a naive split on '"' turns the rest of the file into garbage.
	imp, err := ImportMalleable(slackish)
	if err != nil {
		t.Fatalf("the escaped-quote prepend broke the lexer: %v", err)
	}
	if note := noteFor(imp.Unmapped, "http-get.server"); note == nil {
		t.Error("the server block after the escaped-quote string was lost")
	}

	// Comments, blank lines and a label on a block.
	p, err := ParseMalleableText(`# comment with "quotes" and { braces }
set useragent "x";   # trailing comment
transform-x64 "my-variant" {
    prepend "\x90\x90";
}
`)
	if err != nil {
		t.Fatalf("ParseMalleableText: %v", err)
	}
	if p.Sets["useragent"] != "x" {
		t.Errorf("a trailing comment ate the value: %q", p.Sets["useragent"])
	}
	if b := p.find("transform-x64"); b == nil {
		t.Error("a labelled block was not parsed")
	} else if b.Label != "my-variant" {
		t.Errorf("block label = %q", b.Label)
	}
}

func TestBrokenSyntaxIsAnErrorRatherThanAQuietPartialImport(t *testing.T) {
	for name, src := range map[string]string{
		"unterminated string": `set useragent "oops;`,
		"unclosed block":      `http-get { set uri "/a";`,
		"stray close":         `set x "1"; }`,
	} {
		if _, err := ImportMalleable(src); err == nil {
			t.Errorf("%s was accepted; a half-read profile is worse than a refusal", name)
		}
	}
	// But an UNKNOWN directive must NOT fail the file — it must be reported.
	imp, err := ImportMalleable(`set wobble "7";` + "\n" + `wibble { set x "1"; }`)
	if err != nil {
		t.Fatalf("an unknown directive failed the whole profile: %v", err)
	}
	if noteFor(imp.Unmapped, "wobble") == nil || noteFor(imp.Unmapped, "wibble") == nil {
		t.Errorf("unknown directives were not reported: %+v", imp.Unmapped)
	}
}

func TestExportProducesParseableTextAndSaysWhatItOmits(t *testing.T) {
	src := NetworkConfig{
		UserAgent:   "Testbot 1.0",
		TLSHello:    "chrome",
		TLSMimicSNI: "hooks.example.invalid",
		Endpoints:   []string{"/api/a", "/api/b"},
		Headers:     map[string]string{"Accept": "application/json", "X-Req": "abc"},
		PollMinMs:   18000,
		PollMaxMs:   30000,
		// These have no expression in the language at all.
		LongPoll:   true,
		Gatekeeper: true,
		Obfs:       true,
	}
	out := ExportMalleable("test-cover", src)

	// It must be a profile the language's own parser accepts.
	back, err := ImportMalleable(out)
	if err != nil {
		t.Fatalf("the exported profile does not parse: %v\n%s", err, out)
	}
	if back.Network.UserAgent != src.UserAgent {
		t.Errorf("round trip lost the user agent: %q", back.Network.UserAgent)
	}
	if back.Network.TLSMimicSNI != src.TLSMimicSNI {
		t.Errorf("round trip lost the SNI: %q", back.Network.TLSMimicSNI)
	}
	if strings.Join(back.Network.Endpoints, " ") != "/api/a /api/b" {
		t.Errorf("round trip lost the endpoints: %v", back.Network.Endpoints)
	}
	for k, v := range src.Headers {
		if back.Network.Headers[k] != v {
			t.Errorf("round trip lost header %s: %q", k, back.Network.Headers[k])
		}
	}
	// The fence survives as a centre + downward percentage, which is lossy by a
	// rounding step — assert it lands back inside one second.
	if d := back.Network.PollMaxMs - src.PollMaxMs; d != 0 {
		t.Errorf("round trip moved poll_max by %dms", d)
	}
	if d := back.Network.PollMinMs - src.PollMinMs; d < -1000 || d > 1000 {
		t.Errorf("round trip moved poll_min by %dms; the centre+percentage form rounds, "+
			"but not by more than a second here", d)
	}

	// And it must declare what it could NOT carry, or a reader will take it for
	// a working Cobalt Strike profile.
	for _, want := range []string{
		"transform blocks", // nothing to generate them from
		"not a working Cobalt Strike profile",
		"gatekeeper",  // this transport's own behaviour
		"ClientHello", // a JA3 mimic cannot be expressed at all
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the exported header does not mention %q:\n%s", want, out)
		}
	}
	// The uTLS family is genuinely inexpressible, so it must be named in the
	// header rather than quietly lost.
	if !strings.Contains(out, "chrome") {
		t.Error("the exported header does not name the ClientHello family it dropped")
	}
}

func TestExportOfAnEmptyConfigIsStillValid(t *testing.T) {
	out := ExportMalleable("", NetworkConfig{})
	if _, err := ImportMalleable(out); err != nil {
		t.Fatalf("an empty config exported unparseable text: %v\n%s", err, out)
	}
	if !strings.Contains(out, "set uri") {
		t.Error("the exported profile has no URI at all; a profile without one is not usable")
	}
}
