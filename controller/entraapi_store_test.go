//go:build !nosqlite

package main

// THE ONE STORE-BACKED ENTRA TEST, AND WHY IT LIVES APART FROM THE OTHER TWO.
//
// storeapi_nosqlite_test.go's withStore is deliberately METHOD-LESS under
// -tags nosqlite — it is a t.Skip helper that returns nothing, because handing
// back a placeholder would let a store test pass in a build with no store. Its
// own comment states the other half of that contract: "the store-independent
// tests in this package do run."
//
// entraapi_test.go holds two store-independent tests, and honouring both halves
// means the store-backed one has to be the thing that is tagged out, not the
// file around it. Tagging the whole file would have compiled away
// TestTheSessionKeyEncodingIsReportedAndAmbiguityRefused and
// TestThePlanNamesTheNetworkStepsAndWhereTheyMustRun, which need no store and
// which the nosqlite build is the only build that would have stopped running —
// silently, since a compiled-out test reports nothing at all.
//
// This is the house shape: pretextapi_store_test.go, reportapi_store_test.go,
// riderapply_store_test.go and lootcookieattrs_store_test.go all carry the
// store-dependent half of their feature's tests behind this same tag.

import (
	"testing"

	"internal/sync-mesh/pkg/store"
)

// A COLLECTOR'S NOTE MUST REACH THE LOOT LIST.
//
// This is point 1 of the PRT chain's two failure modes, stated in full at the
// head of entraapi_test.go: a FORGED assertion and a CAPTURED one are different
// evidence, and the provenance has to survive the trip into Loot.
//
// MEASURED DEFECT. store.Finding.Detail is where a collector writes what the
// operator needs to know about one item — "FORGED here, not captured", or the
// automatic collector's PATTERN-MATCHED marker that separates a tool's
// assertion from a regular expression's guess. The read path built every
// loot.Item without it, so all of those notes were silently discarded: the Loot
// list showed 0 items with a note where it should have shown 12.
func TestACollectorsDetailBecomesTheLootItemsNote(t *testing.T) {
	s := withStore(t)
	s.SetPersistFull(true)

	const note = "FORGED here from a PRT + session key (not captured from a session)."
	if err := s.AddFinding(store.Finding{
		Peer:      "12D3KooWtest",
		Collector: "entra-prt-forge",
		Type:      "cookie",
		Preview:   "x-ms-RefreshTokenCredential",
		Detail:    note,
		Value:     "eyJhbGciOiJIUzI1NiJ9.e30.sig",
		Source:    "login.microsoftonline.com",
	}); err != nil {
		t.Fatalf("AddFinding: %v", err)
	}

	items, _, err := lootItemsFromStore(s)
	if err != nil {
		t.Fatalf("lootItemsFromStore: %v", err)
	}
	var found bool
	for _, it := range items {
		if it.Source.Collector != "entra-prt-forge" {
			continue
		}
		found = true
		if it.Note != note {
			t.Errorf("the collector's note did not survive the read path:\n got  %q\n "+
				"want %q\nWithout it a report cannot tell a forged assertion from a "+
				"captured one", it.Note, note)
		}
	}
	if !found {
		t.Fatal("the finding did not appear in the loot list at all")
	}
}
