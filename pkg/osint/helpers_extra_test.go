package osint

import (
	"net"
	"testing"
)

// TestMergeStrings verifies the dedup + trim + drop-empty semantics of the
// mergeStrings helper (used to fold multi-source result lists).
func TestMergeStrings(t *testing.T) {
	got := mergeStrings([]string{"a", " b ", "a", ""}, []string{"b", "c", "  "})
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("mergeStrings length = %d (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mergeStrings[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// Both empty → nil/empty result.
	if out := mergeStrings(nil, nil); len(out) != 0 {
		t.Errorf("mergeStrings(nil,nil) = %v, want empty", out)
	}
}

// TestParseCIDRTo checks the cloud-range CIDR appender: valid CIDRs are added
// with their provider/region tags; empty and malformed input are dropped.
func TestParseCIDRTo(t *testing.T) {
	var list []cloudNet
	parseCIDRTo(&list, "8.8.8.0/24", "gcp", "global")
	parseCIDRTo(&list, "  ", "gcp", "global")       // empty → skipped
	parseCIDRTo(&list, "not-a-cidr", "gcp", "x")    // invalid → skipped
	parseCIDRTo(&list, "2001:4860::/32", "gcp", "") // v6 ok
	if len(list) != 2 {
		t.Fatalf("parseCIDRTo added %d nets, want 2: %+v", len(list), list)
	}
	if list[0].provider != "gcp" || list[0].region != "global" || list[0].net == nil {
		t.Errorf("first cloudNet not tagged correctly: %+v", list[0])
	}
	if !list[0].net.Contains(net.ParseIP("8.8.8.42")) {
		t.Errorf("parsed net should contain 8.8.8.42: %v", list[0].net)
	}
}
