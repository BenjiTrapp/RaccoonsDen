//go:build !nosqlite

package main

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func authTokensAuditLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "rider authtokens") {
			out = append(out, l)
		}
	}
	return out
}

func TestAuthTokensTurnsTheSelectedLootIntoABlockAndAuditsTheRead(t *testing.T) {
	idx := riderLootFixture(t)
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedRideSession(t, "at1", f)
	out := riderServe(t, http.MethodPost, "/api/rider/authtokens",
		`{"session":"at1","indices":[`+itoa(idx["SID"])+`,`+itoa(idx["AUTH"])+`]}`)
	if e, has := out["error"]; has {
		t.Fatalf("a valid selection was refused: %v", e)
	}
	config, _ := out["config"].(string)
	for _, w := range []string{"auth_tokens", ".x.test", "SID", "AUTH"} {
		if !strings.Contains(config, w) {
			t.Errorf("the block does not contain %q:\n%s", w, config)
		}
	}
	if strings.Contains(config, "SECRET") {
		t.Errorf("the block carries a cookie value:\n%s", config)
	}
	if h, _ := out["honesty"].([]any); len(h) == 0 {
		t.Error("the response dropped AuthTokens' honesty lines")
	}
	joined := strings.Join(authTokensAuditLines(t, path), "\n")
	for _, w := range []string{"2 stored cookie record(s) read", "at1", "cookie SID for .x.test", "peer-a", "peer-c"} {
		if !strings.Contains(joined, w) {
			t.Errorf("the audit trail does not contain %q:\n%s", w, joined)
		}
	}
	if strings.Contains(joined, "SECRET") {
		t.Errorf("the audit trail holds a value:\n%s", joined)
	}
}

func TestAuthTokensRefusesBadSelectionsTheWayApplyDoes(t *testing.T) {
	idx := riderLootFixture(t)
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedRideSession(t, "at2", f)
	cases := map[string]struct{ body, want string }{
		"no indices":   {`{"session":"at2","indices":[]}`, "indices"},
		"out of range": {`{"session":"at2","indices":[` + itoa(idx["SID"]) + `,99]}`, "no item 99"},
		"a password":   {`{"session":"at2","indices":[` + itoa(idx["bob"]) + `]}`, "not a cookie"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := riderServe(t, http.MethodPost, "/api/rider/authtokens", tc.body)
			if msg, _ := out["error"].(string); !strings.Contains(msg, tc.want) {
				t.Errorf("refusal %q does not carry %q", msg, tc.want)
			}
			if _, has := out["config"]; has {
				t.Error("a refused selection still returned a block")
			}
		})
	}
	if lines := authTokensAuditLines(t, path); len(lines) != 0 {
		t.Errorf("a refused selection left %d audit entries:\n%s", len(lines), strings.Join(lines, "\n"))
	}
}

func TestAuthTokensIsRefusedByTheLeakGateBeforeTheStoreIsRead(t *testing.T) {
	idx := riderLootFixture(t)
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	leakingRideSession(t, "at3", f)
	out := riderServe(t, http.MethodPost, "/api/rider/authtokens", `{"session":"at3","indices":[`+itoa(idx["SID"])+`]}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("a leaking session was not refused by its address: %v", out)
	}
	if lines := authTokensAuditLines(t, path); len(lines) != 0 {
		t.Errorf("the store was read for a refused session: %s", strings.Join(lines, "\n"))
	}
	out = riderServe(t, http.MethodPost, "/api/rider/authtokens", `{"indices":[`+itoa(idx["SID"])+`]}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, `no ride session ""`) {
		t.Errorf("a request with no session was not refused: %v", out)
	}
}
