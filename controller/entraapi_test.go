package main

// THE PRT CHAIN, AND THE TWO THINGS A TOOL MUST NOT GET WRONG ABOUT IT.
//
//  1. A FORGED ASSERTION AND A CAPTURED ONE ARE DIFFERENT EVIDENCE. A captured
//     cookie proves somebody was signed in on that host. A forged one proves
//     only that a PRT and its session key were held. A report that cannot tell
//     them apart cannot say how the access was obtained — so the provenance has
//     to survive the trip into Loot, and that is where it was being dropped.
//     Its test needs a real store, so it lives in entraapi_store_test.go behind
//     //go:build !nosqlite; the two tests BELOW need no store and therefore
//     stay here, where the nosqlite build still runs them.
//  2. A SESSION KEY DECODED THE WRONG WAY is 32 bytes of the wrong value, and
//     the only symptom is a cookie the service rejects. So which encoding was
//     used is reported rather than assumed, and an ambiguous input is refused
//     rather than guessed at.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// THE SESSION KEY'S ENCODING IS DETERMINED, NOT GUESSED, AND REPORTED.
func TestTheSessionKeyEncodingIsReportedAndAmbiguityRefused(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}

	// All three accepted shapes decode to the SAME bytes, which is the only
	// thing that matters.
	for name, in := range map[string]string{
		"64 hex characters": hex.EncodeToString(raw),
		"standard base64":   base64.StdEncoding.EncodeToString(raw),
		"base64url":         base64.RawURLEncoding.EncodeToString(raw),
	} {
		got, how, err := decodeSessionKey(in)
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
			continue
		}
		if string(got) != string(raw) {
			t.Errorf("%s decoded to different bytes", name)
		}
		if how != name {
			// base64url of 32 bytes with no padding is also valid standard
			// base64 input, so the two can legitimately be reported either way
			// — what must never happen is a silent choice.
			if how == "" {
				t.Errorf("%s decoded without saying how", name)
			}
		}
	}

	// A LONGER VALUE IS THE INTERESTING FAILURE: it is almost always the
	// ENCRYPTED session key blob, which the device has to decrypt first.
	long := base64.StdEncoding.EncodeToString(make([]byte, 256))
	if _, _, err := decodeSessionKey(long); err == nil {
		t.Error("a 256-byte value was accepted as a session key")
	} else {
		if !strings.Contains(err.Error(), "ENCRYPTED") {
			t.Errorf("the refusal does not name the likely cause: %v", err)
		}
		if !strings.Contains(err.Error(), "transport key") {
			t.Errorf("the refusal does not say what would decrypt it: %v", err)
		}
	}

	// Undecodable input is refused with the reason it was not guessed at.
	if _, _, err := decodeSessionKey("this is not a key at all"); err == nil {
		t.Error("nonsense was accepted as a session key")
	} else if !strings.Contains(err.Error(), "wrong value") {
		t.Errorf("the refusal does not say why a third encoding is not attempted: %v",
			err)
	}
}

// THE UNIMPLEMENTED STEPS ARE NAMED, WITH WHERE THEY HAVE TO RUN.
//
// An absent endpoint reads as a missing feature. The four network steps of the
// ROADtools chain are listed as not implemented, each with the reason they
// cannot run from the controller — Conditional Access evaluates the source
// address, and a device registered from the operator's own egress disagrees
// with itself in the tenant's sign-in logs.
func TestThePlanNamesTheNetworkStepsAndWhereTheyMustRun(t *testing.T) {
	b, err := os.ReadFile("entraapi.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)

	for what, want := range map[string]string{
		"device registration": "register a device in Entra",
		"the PRT request":     "request a PRT with a device certificate",
		"Intune enrolment":    "enrol the device in Intune",
		"the MFA claim":       "enrich a PRT with an MFA claim",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the plan does not name %s (no %q), so the gap reads as a "+
				"missing feature rather than a boundary", what, want)
		}
	}
	// And each says it belongs on a peer, for the reason that matters.
	if !strings.Contains(src, "Conditional Access evaluates the source address") {
		t.Error("the plan does not say WHY the network steps must run on a peer; " +
			"without that someone will add the convenient button")
	}
	if !strings.Contains(src, "does NOT guarantee compliance") {
		t.Error("the plan does not warn that enrolling is not the same as being " +
			"compliant, which is the assumption that makes this technique fail")
	}
	// Credit where the technique comes from.
	if !strings.Contains(src, "Dirk-jan Mollema") {
		t.Error("the plan does not credit ROADtools, whose chain this is")
	}
}
