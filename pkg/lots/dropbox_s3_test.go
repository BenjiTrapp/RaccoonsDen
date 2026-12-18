package lots

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestDropboxBackend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	// store maps a dropbox path -> file content.
	store := map[string]string{}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "dbx-test")
		switch {
		case strings.HasSuffix(r.URL.Path, "/files/upload"):
			var arg struct {
				Path string `json:"path"`
			}
			json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg)
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			store[arg.Path] = string(body)
			mu.Unlock()
			fmt.Fprintf(w, `{"name":%q,"path_lower":%q}`, arg.Path, strings.ToLower(arg.Path))

		case strings.HasSuffix(r.URL.Path, "/files/list_folder"):
			mu.Lock()
			type entry struct {
				Tag       string `json:".tag"`
				Name      string `json:"name"`
				PathLower string `json:"path_lower"`
			}
			var entries []entry
			for p := range store {
				entries = append(entries, entry{Tag: "file", Name: p, PathLower: strings.ToLower(p)})
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"entries": entries})

		case strings.HasSuffix(r.URL.Path, "/files/download"):
			var arg struct {
				Path string `json:"path"`
			}
			json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg)
			mu.Lock()
			content := store[arg.Path]
			mu.Unlock()
			io.WriteString(w, content)

		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	roundTrip(t, &DropboxBackend{Token: "dbx-test", Folder: "/rd", APIURL: ts.URL, ContentURL: ts.URL})
}

func TestDropboxBackend_APIError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error_summary":"path/not_found/"}`, http.StatusConflict)
	}))
	defer ts.Close()

	be := &DropboxBackend{Token: "t", Folder: "/rd", APIURL: ts.URL, ContentURL: ts.URL}
	if _, err := NewChannel(be, testPSK).Recv(context.Background()); err == nil {
		t.Fatal("expected error from failing list_folder")
	}
}

func TestS3Backend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	store := map[string]string{} // request path -> object content

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("missing SigV4 Authorization header: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Error("missing X-Amz-Date / X-Amz-Content-Sha256")
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			mu.Lock()
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0"?><ListBucketResult>`)
			for path := range store {
				key := strings.TrimPrefix(path, "/bucket/")
				fmt.Fprintf(&sb, "<Contents><Key>%s</Key></Contents>", key)
			}
			sb.WriteString(`</ListBucketResult>`)
			mu.Unlock()
			io.WriteString(w, sb.String())

		case r.Method == http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			store[r.URL.Path] = string(body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodGet:
			mu.Lock()
			content, ok := store[r.URL.Path]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			io.WriteString(w, content)

		default:
			http.Error(w, "bad", http.StatusBadRequest)
		}
	}))
	defer ts.Close()

	roundTrip(t, &S3Backend{
		AccessKey: "AKIDEXAMPLE",
		SecretKey: "secret",
		Region:    "us-east-1",
		Bucket:    "bucket",
		Prefix:    "rd/",
		Endpoint:  ts.URL,
	})
}

func TestS3Backend_APIError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
	}))
	defer ts.Close()

	be := &S3Backend{AccessKey: "AK", SecretKey: "s", Region: "us-east-1", Bucket: "b", Endpoint: ts.URL}
	if _, err := NewChannel(be, testPSK).Recv(context.Background()); err == nil {
		t.Fatal("expected error from failing list")
	}
}

func TestAWSURIEncode(t *testing.T) {
	cases := []struct {
		in          string
		encodeSlash bool
		want        string
	}{
		{"rd/", true, "rd%2F"},
		{"rd/", false, "rd/"},
		{"a b", true, "a%20b"},
		{"safe-._~", true, "safe-._~"},
	}
	for _, c := range cases {
		if got := awsURIEncode(c.in, c.encodeSlash); got != c.want {
			t.Errorf("awsURIEncode(%q, %v) = %q, want %q", c.in, c.encodeSlash, got, c.want)
		}
	}
}
