package capmodplan_test

import (
	"encoding/json"
	"os"
	"testing"

	capmodplan "internal/sync-mesh/pkg/capmod/plan"
)

// The conformance vectors pin the baked form from the implant's side: the text
// an implant holds and what parsing it must yield. pkg/capmod cannot also pin
// the EMITTER, because the emitter is here and pkg/capmod must not import this
// package (it would drag pkg/capset into every implant). So the vectors name the
// groups and signer KID that produced each emitted input, and this test
// closes the loop: the emitter must reproduce that text byte for byte. Without
// it a change to BakedFormSignedBy could pass every conformance test while the
// bytes it bakes into new implants drifted from the contract.
func TestBakedFormMatchesTheCommittedVectors(t *testing.T) {
	b, err := os.ReadFile("../testdata/vectors.json")
	if err != nil {
		t.Fatalf("cannot read the conformance vectors: %v", err)
	}
	var v struct {
		Baked []struct {
			Name  string `json:"name"`
			Input string `json:"input"`
			Emit  *struct {
				Groups    []string `json:"groups"`
				SignerKID string   `json:"signer_kid"`
			} `json:"emit"`
		} `json:"baked"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}

	checked := 0
	for _, bv := range v.Baked {
		if bv.Emit == nil {
			continue
		}
		checked++
		got, err := capmodplan.BakedFormSignedBy(bv.Emit.Groups, bv.Emit.SignerKID)
		if err != nil {
			t.Errorf("baked vector %q: emitter refused its own vector inputs: %v", bv.Name, err)
			continue
		}
		if string(got) != bv.Input {
			t.Errorf("baked vector %q: BakedFormSignedBy(%v, %q) emits\n  %s\ncontract says\n  %s\n  new implants would carry a table the contract does not describe",
				bv.Name, bv.Emit.Groups, bv.Emit.SignerKID, got, bv.Input)
		}
	}
	if checked == 0 {
		t.Fatal("no baked vector names an emitter input: the emitter is unpinned")
	}
}
