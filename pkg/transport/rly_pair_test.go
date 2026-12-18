// This file carries no build tag, and that is what makes it a guard rather
// than a convention: it reads SOURCE, so it measures both halves in whichever
// build configuration it is run from.
//
// It is pair_test.go's assertion applied to THIS package's second tagged pair.
// The helpers — typeList, exportedSurface, halves — live there and are shared;
// halves takes the two constraints as parameters so each pair is measured
// against its own tag, and neither pair's files appear in the other's lists.
// What makes that split safe is pair_test.go's
// TestEveryNonTestFileIsInAPairOrNamedExempt, which is the one test that reads
// BOTH pairs: it is what says no non-test file of this package is unclassified
// by both of them, since a file neither pair lists is a file neither parity
// test measures.
//
// WHY THE SURFACES HAVE TO BE EQUAL HERE in particular. pkg/node is untagged
// and names RlyTransport, NewRlyTransportConstructor and IsRlyAddr
// unconditionally, so a name on one side of the seam only is a package that
// compiles in one build configuration. And libp2p requires *RlyTransport to BE
// a transport.Transport: a method missing from the stub does not fail at the
// name, it fails inside libp2p.New with an fx type error, which is the one
// failure mode the stub exists to avoid. That is the same argument ygg_off.go
// makes for the sibling overlay transport, and it is why Dial, CanDial, Listen,
// Protocols and Proxy are all in the stub rather than only the two a caller
// here spells out.

package transport

import (
	"sort"
	"testing"
)

const (
	rlyOnTag  = "//go:build relayalt"
	rlyOffTag = "//go:build !relayalt"
)

func TestRlyHalvesArePaired(t *testing.T) {
	on, off := halves(t, rlyOnTag, rlyOffTag)
	if len(on) == 0 || len(off) == 0 {
		t.Fatalf("need files under both %q and %q, found %v and %v", rlyOnTag, rlyOffTag, on, off)
	}
	onSurf, offSurf := exportedSurface(t, on), exportedSurface(t, off)

	var keys []string
	for k := range onSurf {
		keys = append(keys, k)
	}
	for k := range offSurf {
		if _, ok := onSurf[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, inOn := onSurf[k]
		b, inOff := offSurf[k]
		switch {
		case !inOff:
			t.Errorf("%s is exported by %v but has no counterpart in %v: a build without relayalt would not compile for a caller that named it", k, on, off)
		case !inOn:
			t.Errorf("%s is exported by %v but not by %v", k, off, on)
		case a != b:
			t.Errorf("%s differs between the halves:\n  relayalt:  %s\n  !relayalt: %s", k, a, b)
		}
	}
}
