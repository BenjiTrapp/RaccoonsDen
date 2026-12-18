package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGitHubHarvest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/users/alice/repos", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[
			{"name":"proj","full_name":"alice/proj","fork":false},
			{"name":"forked","full_name":"alice/forked","fork":true}
		]`))
	})
	mux.HandleFunc("/repos/alice/proj/commits", func(w http.ResponseWriter, r *http.Request) {
		// The forked repo must never be queried.
		w.Write([]byte(`[
			{"commit":{"author":{"name":"Alice A","email":"alice@corp.com"},"committer":{"name":"Alice A","email":"alice@corp.com"}}},
			{"commit":{"author":{"name":"Alice","email":"12345+alice@users.noreply.github.com"},"committer":{"name":"GitHub","email":"noreply@github.com"}}}
		]`))
	})
	mux.HandleFunc("/repos/alice/forked/commits", func(w http.ResponseWriter, r *http.Request) {
		t.Error("forked repo should be skipped")
	})
	mux.HandleFunc("/users/alice/events/public", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[
			{"type":"PushEvent","repo":{"name":"alice/other"},"payload":{"commits":[{"author":{"name":"Alice A","email":"a.alice@personal.dev"}}]}},
			{"type":"WatchEvent","repo":{"name":"alice/x"},"payload":{"commits":[]}}
		]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	res := GitHubHarvest(context.Background(), c, "alice", "", 20)

	// Real emails deduped (noreply excluded from Emails).
	wantEmails := map[string]bool{"alice@corp.com": false, "a.alice@personal.dev": false, "noreply@github.com": false}
	for _, e := range res.Emails {
		if _, ok := wantEmails[e]; ok {
			wantEmails[e] = true
		}
	}
	if !wantEmails["alice@corp.com"] || !wantEmails["a.alice@personal.dev"] {
		t.Errorf("expected corp + personal emails, got %v", res.Emails)
	}
	// noreply@github.com is a committer email but NOT a users.noreply anonymized
	// address, so it legitimately appears; the users.noreply one must NOT.
	for _, e := range res.Emails {
		if strings.HasSuffix(e, "users.noreply.github.com") {
			t.Errorf("anonymized noreply email leaked into Emails: %q", e)
		}
	}
	if len(res.Repos) != 1 || res.Repos[0] != "alice/proj" {
		t.Errorf("forks should be excluded from Repos: %v", res.Repos)
	}
}

func TestGitHubDorksNeedsToken(t *testing.T) {
	c := &http.Client{Timeout: 5 * time.Second}
	res := GitHubDorks(context.Background(), c, "corp.com", "", nil, 5)
	if len(res.Hits) != 0 {
		t.Errorf("no token ⇒ no hits, got %d", len(res.Hits))
	}
	if len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "token") {
		t.Errorf("no token must yield an honest token error, got %v", res.Errors)
	}
}

func TestGitHubDorks(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/code", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"total_count":1,"items":[{"path":".env","html_url":"https://github.com/x/y/blob/main/.env","repository":{"full_name":"x/y"}}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	res := GitHubDorks(context.Background(), c, "corp.com", "tok123", []string{`"@corp.com" password`}, 5)
	if len(res.Hits) != 1 || res.Hits[0].Repo != "x/y" || res.Hits[0].Path != ".env" {
		t.Fatalf("dork hit not parsed: %+v", res.Hits)
	}
	if gotAuth != "Bearer tok123" {
		t.Errorf("token must ride the Authorization header, got %q", gotAuth)
	}
}

func TestDefaultDorks(t *testing.T) {
	d := DefaultDorks("Corp.COM")
	if len(d) == 0 {
		t.Fatal("expected default dorks")
	}
	for _, q := range d {
		if !strings.Contains(q, "corp.com") {
			t.Errorf("dork must be scoped to the lowercased domain: %q", q)
		}
	}
}
