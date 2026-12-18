//go:build relayalt

package rlysig

import (
	"strings"
	"testing"
	"time"
)

// The record encoding the four channels in pkg/rlyback share. The encoding
// lives here with the frame it carries, so its test does too; the backends that
// put records on a channel are tested in that package.

// recordLabel is the rendezvous these assertions are about, and freshRecordFrame
// is a frame that belongs at it.
var recordLabel = Label(testPSK, testPeerID)

func freshRecordFrame(label string) Frame {
	return Frame{Label: label, Addr: testAddr, Issued: time.Now(), Nonce: 7}
}

func TestRecordRoundTripsAndRejects(t *testing.T) {
	sealed := mustSeal(t, freshRecordFrame(recordLabel), testPSK)
	rec := EncodeRecord(recordLabel, sealed)
	if !IsRecord(rec) {
		t.Errorf("IsRecord says its own encoding is not a record: %q", rec)
	}
	got, ok := DecodeRecord(rec)
	if !ok {
		t.Fatalf("DecodeRecord refused %q", rec)
	}
	if got.label != recordLabel || got.value != sealed {
		t.Errorf("DecodeRecord gave %+v, want label %q value %q", got, recordLabel, sealed)
	}

	// Everything a shared channel also carries has to be refused, and quietly:
	// a real command, prose, a half-written line, an oversize value.
	for _, s := range []string{
		"",
		"whoami",
		"cat /etc/passwd",
		"rsg1",
		"rsg1 " + recordLabel,
		"rsg1 " + recordLabel + " ",
		"rsg1 " + strings.ToUpper(recordLabel) + " " + sealed,
		"rsg1 short " + sealed,
		"rsg1 " + recordLabel + " " + strings.Repeat("A", MaxSealedLen+1),
		recordLabel + " " + sealed,
	} {
		if IsRecord(s) && func() bool { _, ok := DecodeRecord(s); return ok }() {
			t.Errorf("DecodeRecord accepted %q", s)
		}
	}
}
