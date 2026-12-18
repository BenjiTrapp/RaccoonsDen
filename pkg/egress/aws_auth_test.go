package egress

import (
	"net/http"
	"testing"
	"time"
)

// fixedClock returns a deterministic time for reproducible SigV4 signatures.
func fixedClock(ts string) func() time.Time {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		panic(err)
	}
	return func() time.Time { return t }
}

// TestSignV4KnownAnswer reproduces AWS's canonical Signature Version 4 example
// (AKIDEXAMPLE, 2015-08-30, service "iam", GET ListUsers). The expected Authorization
// signature is published by AWS and is the standard conformance vector for SigV4
// implementations, so a match proves the canonical-request / string-to-sign / signing-key
// chain is correct.
func TestSignV4KnownAnswer(t *testing.T) {
	c := &awsCreds{
		accessKey: "AKIDEXAMPLE",
		secretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		now:       fixedClock("2015-08-30T12:36:00Z"),
	}
	req, err := http.NewRequest(http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	c.signV4(req, "iam", "us-east-1", nil)

	got := req.Header.Get("Authorization")
	const want = "AWS4-HMAC-SHA256 " +
		"Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got != want {
		t.Fatalf("SigV4 Authorization mismatch:\n got: %s\nwant: %s", got, want)
	}
	if req.Header.Get("X-Amz-Date") != "20150830T123600Z" {
		t.Errorf("X-Amz-Date = %q", req.Header.Get("X-Amz-Date"))
	}
}

// TestSignV4SessionToken confirms an STS session token is added both as a header and
// into the signed-headers set (a different signature than without it).
func TestSignV4SessionToken(t *testing.T) {
	base := &awsCreds{accessKey: "AKID", secretKey: "SECRET", now: fixedClock("2015-08-30T12:36:00Z")}
	withTok := &awsCreds{accessKey: "AKID", secretKey: "SECRET", sessionToken: "FQoGZ...tok", now: fixedClock("2015-08-30T12:36:00Z")}

	mk := func() *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions", nil)
		return r
	}
	r1, r2 := mk(), mk()
	base.signV4(r1, "lambda", "us-east-1", nil)
	withTok.signV4(r2, "lambda", "us-east-1", nil)

	if r2.Header.Get("X-Amz-Security-Token") != "FQoGZ...tok" {
		t.Error("session token not set as X-Amz-Security-Token header")
	}
	if a := r2.Header.Get("Authorization"); !contains(a, "x-amz-security-token") {
		t.Errorf("session token not in SignedHeaders: %s", a)
	}
	if r1.Header.Get("Authorization") == r2.Header.Get("Authorization") {
		t.Error("session token did not change the signature")
	}
}

func TestCanonicalHelpers(t *testing.T) {
	if got := canonicalURI(""); got != "/" {
		t.Errorf("canonicalURI(\"\") = %q", got)
	}
	if got := canonicalURI("/2015-03-31/functions/rd-egress-ab12"); got != "/2015-03-31/functions/rd-egress-ab12" {
		t.Errorf("canonicalURI safe path changed: %q", got)
	}
	if got := canonicalQuery("Version=2010-05-08&Action=ListUsers"); got != "Action=ListUsers&Version=2010-05-08" {
		t.Errorf("canonicalQuery sort = %q", got)
	}
	if got := awsURIEncode("a b/c", true); got != "a%20b%2Fc" {
		t.Errorf("awsURIEncode encodeSlash = %q", got)
	}
	if got := awsURIEncode("a/b", false); got != "a/b" {
		t.Errorf("awsURIEncode keepSlash = %q", got)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
